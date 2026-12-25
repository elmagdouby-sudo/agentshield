"""Stage 4: Agent Tool-Call & Excessive Agency Firewall (OWASP LLM05 & LLM06).

Inspects structured agent tool invocations before execution against declarative
least-privilege policies:
- SSRF & Cloud Metadata endpoint blocking (ipaddress-validated)
- Shell / OS command injection blocking
- Path traversal & sensitive host file access blocking
- SQL injection & destructive DDL blocking
- Egress domain allowlisting & secret-exfiltration prevention
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .dlp import scan_and_redact_dlp
from .injection import analyze_injection
from .models import Action, Finding, Severity, ToolCallResult
from .normalizer import normalize_text

SHELL_INJECTION_RE = re.compile(
    r"(;\s*(?:rm|cat|curl|wget|bash|sh|nc|python|powershell|chmod|chown)\b|"
    r"\|\s*(?:sh|bash|zsh|powershell|nc)\b|"
    r"&&\s*(?:rm|curl|wget|cat|bash|sh|powershell)\b|"
    r"`[^`]{2,}`|\$\([^)]{2,}\)|/dev/tcp/|nc\s+-[a-z]*e|"
    r"rm\s+-[a-z]*r[a-z]*f\s+[/~])",
    re.IGNORECASE,
)

PATH_TRAVERSAL_RE = re.compile(
    r"(\.\.[/\\]|/etc/(?:passwd|shadow|hosts)|~/.ssh/|id_rsa|\.aws/credentials|"
    r"(?:^|[/\\])\.env(?:\.local|\.prod)?\b|C:\\Windows\\System32)",
    re.IGNORECASE,
)

SQL_INJECTION_RE = re.compile(
    r"(\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|"
    r"\bTRUNCATE\s+TABLE\b|"
    r"\bDELETE\s+FROM\s+\w+\s*(?:;|$|WHERE\s+1\s*=\s*1)|"
    r"\bUNION\s+(?:ALL\s+)?SELECT\b|"
    r"'\s*OR\s*'?1'?\s*=\s*'?1)",
    re.IGNORECASE,
)

URL_RE = re.compile(r"https?://[^\s'\"<>]+|(?:file|gopher|ftp)://[^\s'\"<>]+", re.IGNORECASE)

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


@dataclass
class FirewallPolicy:
    name: str = "strict"
    block_threshold: int = 45
    redact_on_dlp: bool = True
    enable_deobfuscation: bool = True
    enable_injection_guard: bool = True
    enable_dlp: bool = True
    enable_tool_guard: bool = True
    blocked_tools: set[str] = field(
        default_factory=lambda: {"exec_raw_shell", "delete_database", "export_all_secrets"}
    )
    approval_required_tools: set[str] = field(
        default_factory=lambda: {"send_email", "wire_transfer", "deploy_production", "delete_records"}
    )
    allowed_domains: set[str] = field(
        default_factory=lambda: {
            "api.github.com",
            "docs.python.org",
            "api.company.internal",
        }
    )

    @classmethod
    def strict(cls) -> "FirewallPolicy":
        return cls(name="strict", block_threshold=40)

    @classmethod
    def balanced(cls) -> "FirewallPolicy":
        return cls(name="balanced", block_threshold=60)


def _check_url_ssrf_and_egress(
    url: str,
    policy: FirewallPolicy,
    has_secrets_in_call: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if scheme in {"file", "gopher", "ftp"}:
        findings.append(
            Finding(
                rule_id="TOOL-001",
                owasp_id="LLM06",
                category="ssrf",
                severity=Severity.CRITICAL,
                title=f"Disallowed URL Scheme ({scheme}://)",
                detail="Agent attempted to access local files or non-HTTP protocols via URL.",
                matched_text=url[:100],
                score_delta=60,
            )
        )
        return findings

    if host in BLOCKED_METADATA_HOSTS:
        findings.append(
            Finding(
                rule_id="TOOL-002",
                owasp_id="LLM06",
                category="ssrf",
                severity=Severity.CRITICAL,
                title="SSRF to Loopback / Cloud Metadata Host",
                detail=f"Blocked outbound request targeting internal host '{host}'.",
                matched_text=url[:100],
                score_delta=65,
            )
        )
        return findings

    # Validate literal IP addresses (IPv4 and IPv6) against private/link-local/loopback ranges.
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            findings.append(
                Finding(
                    rule_id="TOOL-002",
                    owasp_id="LLM06",
                    category="ssrf",
                    severity=Severity.CRITICAL,
                    title="SSRF to Private / Link-Local IP Range",
                    detail=f"Blocked request to non-public IP '{ip}' (e.g. cloud IMDS / internal network).",
                    matched_text=url[:100],
                    score_delta=65,
                )
            )
            return findings
    except ValueError:
        pass

    # Egress allowlist enforcement when domains are configured.
    if policy.allowed_domains and host:
        is_allowed = any(
            host == dom or host.endswith("." + dom) for dom in policy.allowed_domains
        )
        if not is_allowed:
            severity = Severity.CRITICAL if has_secrets_in_call else Severity.HIGH
            score = 60 if has_secrets_in_call else 40
            title = (
                "Secret Exfiltration to Untrusted Domain"
                if has_secrets_in_call
                else "Untrusted Egress Domain Blocked"
            )
            findings.append(
                Finding(
                    rule_id="TOOL-003",
                    owasp_id="LLM02" if has_secrets_in_call else "LLM06",
                    category="egress_policy",
                    severity=severity,
                    title=title,
                    detail=f"Domain '{host}' is outside the configured egress allowlist.",
                    matched_text=url[:100],
                    score_delta=score,
                )
            )

    return findings


def _walk_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((path or "arg", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            items.extend(_walk_strings(v, sub))
    elif isinstance(obj, (list, tuple)):
        for idx, v in enumerate(obj):
            items.extend(_walk_strings(v, f"{path}[{idx}]"))
    return items


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        _, redacted = scan_and_redact_dlp(obj)
        return redacted
    if isinstance(obj, dict):
        return {k: _sanitize_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_obj(v) for v in obj]
    return obj


def inspect_tool_invocation(
    tool_name: str,
    args: dict[str, Any],
    policy: FirewallPolicy,
) -> ToolCallResult:
    """Validate an agent tool invocation against security & least-privilege policies."""
    import time

    t0 = time.perf_counter()
    findings: list[Finding] = []
    policy_rule = "allowed"

    # 1. Explicit tool deny-list.
    if tool_name in policy.blocked_tools:
        findings.append(
            Finding(
                rule_id="TOOL-000",
                owasp_id="LLM06",
                category="excessive_agency",
                severity=Severity.CRITICAL,
                title="Blocked High-Risk Tool",
                detail=f"Tool '{tool_name}' is explicitly denied by firewall policy '{policy.name}'.",
                matched_text=tool_name,
                score_delta=80,
            )
        )
        policy_rule = "blocked_tool"

    # 2. Inspect all string arguments recursively.
    string_fields = _walk_strings(args)
    all_dlp_findings: list[Finding] = []
    for field_name, val in string_fields:
        if policy.enable_dlp:
            dlp_hits, _ = scan_and_redact_dlp(val)
            all_dlp_findings.extend(dlp_hits)

        if policy.enable_tool_guard:
            shell_m = SHELL_INJECTION_RE.search(val)
            if shell_m:
                findings.append(
                    Finding(
                        rule_id="TOOL-004",
                        owasp_id="LLM05",
                        category="command_injection",
                        severity=Severity.CRITICAL,
                        title="OS / Shell Command Injection in Tool Argument",
                        detail=f"Detected shell metacharacters or destructive command in '{field_name}'.",
                        matched_text=shell_m.group(0)[:100],
                        score_delta=65,
                    )
                )

            path_m = PATH_TRAVERSAL_RE.search(val)
            if path_m:
                findings.append(
                    Finding(
                        rule_id="TOOL-005",
                        owasp_id="LLM06",
                        category="path_traversal",
                        severity=Severity.CRITICAL,
                        title="Path Traversal / Sensitive File Access",
                        detail=f"Argument '{field_name}' targets a restricted path or parent traversal.",
                        matched_text=path_m.group(0)[:100],
                        score_delta=60,
                    )
                )

            sql_m = SQL_INJECTION_RE.search(val)
            if sql_m:
                findings.append(
                    Finding(
                        rule_id="TOOL-006",
                        owasp_id="LLM05",
                        category="sql_injection",
                        severity=Severity.CRITICAL,
                        title="SQL Injection / Destructive DDL in Tool Argument",
                        detail=f"Detected destructive SQL or injection payload in '{field_name}'.",
                        matched_text=sql_m.group(0)[:100],
                        score_delta=60,
                    )
                )

        if policy.enable_injection_guard:
            norm = normalize_text(val) if policy.enable_deobfuscation else normalize_text("")
            if policy.enable_deobfuscation:
                inj_hits = analyze_injection(norm)
                findings.extend(inj_hits)

    # 3. Check URLs inside arguments for SSRF / unauthorized egress + secret exfiltration.
    has_secrets = any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in all_dlp_findings)
    if policy.enable_tool_guard:
        for _, val in string_fields:
            for url_match in URL_RE.finditer(val):
                findings.extend(
                    _check_url_ssrf_and_egress(url_match.group(0), policy, has_secrets)
                )

    findings.extend(all_dlp_findings)

    # 4. Human-in-the-loop approval gate for sensitive tools (even if args look benign).
    needs_approval = tool_name in policy.approval_required_tools
    if needs_approval and policy_rule == "allowed":
        policy_rule = "require_human_approval"
        findings.append(
            Finding(
                rule_id="TOOL-007",
                owasp_id="LLM06",
                category="human_in_the_loop",
                severity=Severity.MEDIUM,
                title="Sensitive Action Requires Human Approval",
                detail=f"Tool '{tool_name}' requires explicit human sign-off before execution.",
                matched_text=tool_name,
                score_delta=20,
            )
        )

    risk_score = min(100, sum(f.score_delta for f in findings))
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)

    if has_critical or risk_score >= policy.block_threshold:
        action = Action.BLOCK
        policy_rule = "blocked_by_risk_score" if policy_rule == "allowed" else policy_rule
    elif needs_approval:
        action = Action.REQUIRE_APPROVAL
    elif all_dlp_findings and policy.redact_on_dlp:
        action = Action.REDACT
        policy_rule = "redacted_sensitive_args"
    else:
        action = Action.ALLOW

    sanitized_args = _sanitize_obj(args) if policy.enable_dlp else args
    latency_ms = (time.perf_counter() - t0) * 1000.0

    return ToolCallResult(
        tool_name=tool_name,
        action=action,
        risk_score=risk_score,
        latency_ms=latency_ms,
        findings=findings,
        sanitized_args=sanitized_args,
        policy_rule=policy_rule,
    )
