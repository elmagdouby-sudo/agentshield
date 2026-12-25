"""Zero-dependency HTTP API and static web console server for AgentShield."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .benchmark import get_redteam_scenarios, run_benchmark
from .firewall import AgentFirewall
from .tool_guard import FirewallPolicy

WEB_DIR = Path(__file__).resolve().parent.parent / "web"


def _build_policy(payload: dict[str, Any]) -> FirewallPolicy:
    cfg = payload.get("policy") or {}
    preset = cfg.get("preset", "strict")
    policy = FirewallPolicy.balanced() if preset == "balanced" else FirewallPolicy.strict()
    if "block_threshold" in cfg:
        policy.block_threshold = int(cfg["block_threshold"])
    if "enable_deobfuscation" in cfg:
        policy.enable_deobfuscation = bool(cfg["enable_deobfuscation"])
    if "enable_injection_guard" in cfg:
        policy.enable_injection_guard = bool(cfg["enable_injection_guard"])
    if "enable_dlp" in cfg:
        policy.enable_dlp = bool(cfg["enable_dlp"])
    if "enable_tool_guard" in cfg:
        policy.enable_tool_guard = bool(cfg["enable_tool_guard"])
    if "allowed_domains" in cfg and isinstance(cfg["allowed_domains"], list):
        policy.allowed_domains = {
            str(d).strip().lower() for d in cfg["allowed_domains"] if str(d).strip()
        }
    return policy


class AgentShieldHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def _send_json(self, data: dict[str, Any] | list[Any], status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(min(length, 256_000))
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json({"status": "ok", "engine": "agentshield-python", "version": "1.0.0"})
            return
        if self.path == "/api/scenarios":
            self._send_json({"scenarios": get_redteam_scenarios()})
            return
        if self.path == "/api/benchmark":
            self._send_json(run_benchmark())
            return
        super().do_GET()

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON body"}, status=HTTPStatus.BAD_REQUEST)
            return

        policy = _build_policy(payload)
        fw = AgentFirewall(policy=policy)

        if self.path == "/api/inspect":
            text = str(payload.get("text", ""))
            result = fw.inspect_input(text)
            self._send_json(result.to_dict())
            return

        if self.path == "/api/inspect-tool":
            tool_name = str(payload.get("tool_name", "unknown_tool"))
            args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
            result = fw.inspect_tool_call(tool_name, args)
            self._send_json(result.to_dict())
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        # Keep server output concise.
        return


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = ThreadingHTTPServer((host, port), AgentShieldHandler)
    print(f"AgentShield console & Python API running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AgentShield server.")
    finally:
        server.server_close()
