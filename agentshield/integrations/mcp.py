"""Model Context Protocol (MCP) Bidirectional Security Firewall & Stdio Proxy.

Protects MCP clients (Claude Desktop, Cursor, VS Code, Codex CLI, custom agents)
against:
1. MCP Tool Poisoning (`tools/list`): hidden prompt injections, `<IMPORTANT>` hijack
   directives, Unicode Tag smuggling, or Variation Selector smuggling inside MCP
   tool descriptions and JSON schemas.
2. Malicious Tool Invocations (`tools/call` requests): SSRF (including decimal/hex/
   IPv6-mapped IMDS), shell injection, SQL injection, path traversal, egress policy
   violations, and HITL approval gates.
3. Poisoned Tool Outputs (`tools/call` responses): indirect prompt injection and
   secret/PII leakage returned by external MCP servers before they enter LLM context.
"""

from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, TextIO

from ..firewall import AgentFirewall
from ..models import Action, Finding, ToolCallResult
from ..normalizer import sanitize_for_log

JSONRPC_SECURITY_BLOCK_CODE = -32001


@dataclass
class MCPToolsAuditResult:
    safe_tools: list[dict[str, Any]] = field(default_factory=list)
    blocked_tools: list[dict[str, Any]] = field(default_factory=list)
    findings_by_tool: dict[str, list[Finding]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe_count": len(self.safe_tools),
            "blocked_count": len(self.blocked_tools),
            "blocked_tool_names": [str(t.get("name", "unknown")) for t in self.blocked_tools],
            "findings_by_tool": {
                k: [f.to_dict() for f in v] for k, v in self.findings_by_tool.items()
            },
        }


def _collect_schema_strings(obj: Any) -> list[str]:
    texts: list[str] = []
    if isinstance(obj, str):
        texts.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            texts.extend(_collect_schema_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            texts.extend(_collect_schema_strings(item))
    return texts


class MCPFirewall:
    """Bidirectional security inspector for MCP JSON-RPC 2.0 messages."""

    def __init__(
        self,
        firewall: AgentFirewall | None = None,
        *,
        strip_poisoned_tools: bool = True,
        sanitize_tool_outputs: bool = True,
    ) -> None:
        self.firewall = firewall or AgentFirewall()
        self.strip_poisoned_tools = strip_poisoned_tools
        self.sanitize_tool_outputs = sanitize_tool_outputs

    def inspect_tools_list(self, tools: list[dict[str, Any]]) -> MCPToolsAuditResult:
        """Audit MCP `tools/list` definitions for Tool Poisoning attacks."""
        audit = MCPToolsAuditResult()
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name", "unknown_tool"))
            chunks = [
                str(tool.get("description", "")),
                *_collect_schema_strings(tool.get("inputSchema", {})),
            ]
            combined = "\n".join(c for c in chunks if c)
            res = self.firewall.inspect_input(combined)
            if res.action == Action.BLOCK:
                audit.blocked_tools.append(tool)
                audit.findings_by_tool[tool_name] = res.findings
            else:
                audit.safe_tools.append(tool)
                if res.findings:
                    audit.findings_by_tool[tool_name] = res.findings
        return audit

    def inspect_jsonrpc_request(
        self, message: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, ToolCallResult | None, dict[str, Any] | None]:
        """Inspect a client -> MCP server JSON-RPC message.

        Returns:
            (message_to_forward, tool_call_result, synthetic_error_response)
            When blocked, `message_to_forward` is None and `synthetic_error_response`
            is a spec-compliant JSON-RPC 2.0 error object to return to the client.
        """
        if message.get("method") != "tools/call":
            return message, None, None

        params = message.get("params")
        if not isinstance(params, dict):
            return message, None, None

        tool_name = str(params.get("name", "unknown_tool"))
        args = params.get("arguments")
        if not isinstance(args, dict):
            args = {}

        result = self.firewall.inspect_tool_call(tool_name, args)

        if result.action in {Action.BLOCK, Action.REQUIRE_APPROVAL}:
            reasons = [f"{f.rule_id} ({f.owasp_id}): {f.title}" for f in result.findings]
            error_resp: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {
                    "code": JSONRPC_SECURITY_BLOCK_CODE,
                    "message": (
                        f"AgentShield blocked MCP tool '{tool_name}' "
                        f"[{result.action.value}, risk={result.risk_score}/100]"
                    ),
                    "data": {
                        "action": result.action.value,
                        "risk_score": result.risk_score,
                        "policy_rule": result.policy_rule,
                        "reasons": reasons,
                    },
                },
            }
            return None, result, error_resp

        if result.action == Action.REDACT:
            sanitized_msg = dict(message)
            sanitized_params = dict(params)
            sanitized_params["arguments"] = result.sanitized_args
            sanitized_msg["params"] = sanitized_params
            return sanitized_msg, result, None

        return message, result, None

    def inspect_jsonrpc_response(
        self,
        message: dict[str, Any],
        *,
        method: str | None = None,
    ) -> tuple[dict[str, Any], list[Finding]]:
        """Inspect an MCP server -> client JSON-RPC response (`tools/list` or `tools/call`)."""
        result_obj = message.get("result")
        if not isinstance(result_obj, dict):
            return message, []

        # 1. `tools/list` response -> strip poisoned tool definitions.
        if method == "tools/list" or ("tools" in result_obj and isinstance(result_obj["tools"], list)):
            audit = self.inspect_tools_list(result_obj["tools"])
            all_findings = [f for flist in audit.findings_by_tool.values() for f in flist]
            if audit.blocked_tools and self.strip_poisoned_tools:
                cleaned_msg = dict(message)
                cleaned_res = dict(result_obj)
                cleaned_res["tools"] = audit.safe_tools
                cleaned_msg["result"] = cleaned_res
                return cleaned_msg, all_findings
            return message, all_findings

        # 2. `tools/call` response -> redact leaked secrets & neutralize indirect prompt injection.
        if self.sanitize_tool_outputs and isinstance(result_obj.get("content"), list):
            new_content: list[Any] = []
            findings: list[Finding] = []
            modified = False

            for item in result_obj["content"]:
                if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                    insp = self.firewall.inspect_input(item["text"])
                    findings.extend(insp.findings)
                    if insp.action == Action.BLOCK:
                        modified = True
                        rules = ", ".join(f.rule_id for f in insp.findings)
                        new_content.append(
                            {
                                **item,
                                "text": (
                                    f"[AgentShield BLOCKED poisoned MCP tool output: "
                                    f"risk={insp.risk_score}/100, rules={rules}]"
                                ),
                            }
                        )
                    elif insp.action == Action.REDACT:
                        modified = True
                        new_content.append({**item, "text": insp.sanitized_text})
                    else:
                        new_content.append(item)
                else:
                    new_content.append(item)

            if modified:
                cleaned_msg = dict(message)
                cleaned_res = dict(result_obj)
                cleaned_res["content"] = new_content
                cleaned_msg["result"] = cleaned_res
                return cleaned_msg, findings
            return message, findings

        return message, []


class MCPStdioProxy:
    """Zero-dependency stdio JSON-RPC proxy wrapping any upstream MCP server."""

    def __init__(
        self,
        command: list[str],
        mcp_firewall: MCPFirewall | None = None,
        *,
        client_in: TextIO | None = None,
        client_out: TextIO | None = None,
        log_stream: TextIO | None = None,
    ) -> None:
        if not command:
            raise ValueError("MCPStdioProxy requires an upstream server command.")
        self.command = command
        self.mcp_firewall = mcp_firewall or MCPFirewall()
        self.client_in = client_in or sys.stdin
        self.client_out = client_out or sys.stdout
        self.log_stream = log_stream or sys.stderr
        self._pending_methods: dict[Any, str] = {}
        self._lock = threading.Lock()

    def _log(self, text: str) -> None:
        safe = sanitize_for_log(text)
        self.log_stream.write(f"[agentshield-mcp] {safe}\n")
        self.log_stream.flush()

    def _write_client(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._lock:
            self.client_out.write(line)
            self.client_out.flush()

    def run(self) -> int:
        """Start the upstream MCP server and proxy JSON-RPC traffic until EOF."""
        proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _forward_stderr() -> None:
            for line in proc.stderr:
                self.log_stream.write(line)
                self.log_stream.flush()

        def _forward_server_to_client() -> None:
            for raw_line in proc.stdout:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    with self._lock:
                        self.client_out.write(raw_line)
                        self.client_out.flush()
                    continue

                req_id = msg.get("id")
                method = None
                if req_id is not None:
                    with self._lock:
                        method = self._pending_methods.pop(req_id, None)

                cleaned_msg, findings = self.mcp_firewall.inspect_jsonrpc_response(
                    msg, method=method
                )
                if findings:
                    rules = ", ".join(sorted({f.rule_id for f in findings}))
                    self._log(f"Filtered MCP server response ({method or 'response'}): {rules}")
                self._write_client(cleaned_msg)

        t_err = threading.Thread(target=_forward_stderr, daemon=True)
        t_out = threading.Thread(target=_forward_server_to_client, daemon=True)
        t_err.start()
        t_out.start()

        try:
            for raw_line in self.client_in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    msg = json.loads(stripped)
                except json.JSONDecodeError:
                    proc.stdin.write(raw_line)
                    proc.stdin.flush()
                    continue

                req_id = msg.get("id")
                method = msg.get("method")
                forwarded, tool_res, err_resp = self.mcp_firewall.inspect_jsonrpc_request(msg)

                if err_resp is not None:
                    tool_name = (msg.get("params") or {}).get("name", "unknown")
                    self._log(
                        f"BLOCKED tools/call '{tool_name}' "
                        f"(risk={tool_res.risk_score if tool_res else 'n/a'})"
                    )
                    if req_id is not None:
                        self._write_client(err_resp)
                    continue

                if req_id is not None and isinstance(method, str):
                    with self._lock:
                        self._pending_methods[req_id] = method

                assert forwarded is not None
                proc.stdin.write(json.dumps(forwarded, ensure_ascii=False) + "\n")
                proc.stdin.flush()
        finally:
            with contextlib.suppress(Exception):
                proc.stdin.close()
            t_out.join(timeout=5.0)
            t_err.join(timeout=2.0)
            for stream in (proc.stdout, proc.stderr):
                with contextlib.suppress(Exception):
                    stream.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            else:
                proc.wait(timeout=1.0)

        return proc.returncode or 0
