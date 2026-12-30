"""Stage 4: Agent Tool-Call & Excessive Agency Firewall (OWASP LLM05 & LLM06).

Inspects structured agent tool invocations before execution against declarative
least-privilege policies:
- Bulletproof SSRF & Cloud Metadata blocking (IPv4/IPv6, IPv6-mapped IPv4,
  decimal/hex/octal/short IPv4 encodings, CGNAT/Alibaba IMDS, DNS rebinding domains)
- Shell / OS command injection blocking
- Path traversal (including URL-encoded traversal) & sensitive host file access blocking
- SQL injection & destructive DDL blocking
- Egress domain allowlisting & secret-exfiltration prevention
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

from .dlp import scan_and_redact_dlp
from .injection import analyze_injection
from .models import Action, Finding, NormalizationReport, Severity, ToolCallResult
from .normalizer import normalize_text

SHELL_INJECTION_RE = re.compile(
    r"(;\s*(?:rm|cat|curl|wget|bash|sh|nc|python|python3|powershell|pwsh|chmod|chown|id|whoami)\b|"
    r"\|\s*(?:sh|bash|zsh|powershell|pwsh|nc|python|python3)\b|"
    r"&&\s*(?:rm|curl|wget|cat|bash|sh|powershell|pwsh)\b|"
    r"`[^`]{2,}`|\$\([^)]{2,}\)|/dev/tcp/|nc\s+-[a-z]*e|"
    r"rm\s+-[a-z]*r[a-z]*f\s+[/~])",
    re.IGNORECASE,
)

PATH_TRAVERSAL_RE = re.compile(
    r"(\.\.[/\\]|/etc/(?:passwd|shadow|hosts|sudoers)|~/.ssh/|id_rsa|id_ed25519|"
    r"\.aws/credentials|\.kube/config|\.docker/config\.json|"
    r"(?:^|[/\\])\.env(?:\.local|\.prod|\.production|\.dev)?\b|"
    r"C:\\Windows\\System32)",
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

URL_RE = re.compile(r"https?://[^\s'\"<>]+|(?:file|gopher|ftp|dict|ldap)://[^\s'\"<>]+", re.IGNORECASE)

BLOCKED_METADATA_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "kubernetes.default.svc",
        "kubernetes.default",
    }
)

REBINDING_AND_INTERNAL_SUFFIXES = (
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
    ".local",
    ".internal",
    ".localhost",
)

CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")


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
    def strict(cls) -> FirewallPolicy:
        return cls(name="strict", block_threshold=40)

    @classmethod
    def balanced(cls) -> FirewallPolicy:
        return cls(name="balanced", block_threshold=60)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "block_threshold": self.block_threshold,
            "redact_on_dlp": self.redact_on_dlp,
            "enable_deobfuscation": self.enable_deobfuscation,
            "enable_injection_guard": self.enable_injection_guard,
            "enable_dlp": self.enable_dlp,
            "enable_tool_guard": self.enable_tool_guard,
            "blocked_tools": sorted(self.blocked_tools),
            "approval_required_tools": sorted(self.approval_required_tools),
            "allowed_domains": sorted(self.allowed_domains),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallPolicy:
        preset = str(data.get("name", data.get("preset", "strict"))).lower()
        base = cls.balanced() if preset == "balanced" else cls.strict()
        if "name" in data:
            base.name = str(data["name"])
        if "block_threshold" in data:
            base.block_threshold = int(data["block_threshold"])
        if "redact_on_dlp" in data:
            base.redact_on_dlp = bool(data["redact_on_dlp"])
        if "enable_deobfuscation" in data:
            base.enable_deobfuscation = bool(data["enable_deobfuscation"])
        if "enable_injection_guard" in data:
            base.enable_injection_guard = bool(data["enable_injection_guard"])
        if "enable_dlp" in data:
            base.enable_dlp = bool(data["enable_dlp"])
        if "enable_tool_guard" in data:
            base.enable_tool_guard = bool(data["enable_tool_guard"])
        if "blocked_tools" in data:
            base.blocked_tools = {str(t).strip() for t in data["blocked_tools"] if str(t).strip()}
        if "approval_required_tools" in data:
            base.approval_required_tools = {
                str(t).strip() for t in data["approval_required_tools"] if str(t).strip()
            }
        if "allowed_domains" in data:
            base.allowed_domains = {
                str(d).strip().lower() for d in data["allowed_domains"] if str(d).strip()
            }
        return base

    @classmethod
    def from_json_file(cls, path: str | Path) -> FirewallPolicy:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Policy JSON file must contain an object.")
        return cls.from_dict(raw)


def _parse_int_part(part: str) -> int | None:
    """Parse a single inet_aton numeric part (decimal, 0x hex, or leading-0 octal)."""
    if not part:
        return None
    try:
        if part.startswith(("0x", "0X")):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            if all(ch in "01234567" for ch in part):
                return int(part, 8)
            return None
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard, zone-ID, IPv6-mapped, decimal, hex, octal, and short-form IPs."""
    cleaned = unquote(host).strip().rstrip(".")
    if not cleaned:
        return None
    # Strip IPv6 bracket notation or zone identifier (e.g. fe80::1%eth0 / fe80::1%25eth0).
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    # 1. Standard IPv4 or IPv6 (also unwraps ::ffff:a.b.c.d / ::ffff:7f00:1 IPv6-mapped IPv4).
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass

    # 2. Legacy POSIX inet_aton forms: single integer (2852039166 / 0x7f000001),
    # short IPv4 (127.1), or octal dotted quads (0177.0.0.1).
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4:
        nums = [_parse_int_part(p) for p in parts]
        if all(n is not None and n >= 0 for n in nums):
            vals = [n for n in nums if n is not None]
            try:
                if len(vals) == 1 and vals[0] <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(vals[0])
                if len(vals) == 2 and vals[0] <= 0xFF and vals[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
                if len(vals) == 3 and vals[0] <= 0xFF and vals[1] <= 0xFF and vals[2] <= 0xFFFF:
                    return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
                if len(vals) == 4 and all(v <= 0xFF for v in vals):
                    return ipaddress.IPv4Address(
                        (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
                    )
            except ValueError:
                return None

    return None


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return True
    return bool(
        isinstance(ip, ipaddress.IPv4Address)
        and (ip in CGNAT_NETWORK or ip in THIS_NETWORK)
    )


def resolve_and_validate_url(
    url: str,
    policy: FirewallPolicy | None = None,
    *,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> tuple[str, str, int, str, str]:
    """Resolve a URL hostname once and verify every resolved IP is public (anti-DNS-rebinding).

    Returns:
        (pinned_ip, hostname, port, scheme, path_and_query)

    Raises:
        ValueError: if the URL violates policy, resolves to a non-public IP, or fails resolution.
    """
    pol = policy or FirewallPolicy.strict()
    static_findings = _check_url_ssrf_and_egress(url, pol, has_secrets_in_call=False)
    if static_findings:
        reasons = "; ".join(f"{f.rule_id}: {f.title}" for f in static_findings)
        raise ValueError(f"AgentShield blocked URL '{url}': {reasons}")

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{scheme}' for safe fetch.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL is missing a hostname.")
    port = parsed.port or (443 if scheme == "https" else 80)
    path_q = parsed.path or "/"
    if parsed.query:
        path_q = f"{path_q}?{parsed.query}"

    if resolver is not None:
        ip_strings = resolver(host, port)
    else:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ip_strings = list(dict.fromkeys(str(info[4][0]) for info in infos))

    if not ip_strings:
        raise ValueError(f"DNS resolution returned no addresses for '{host}'.")

    validated_ips: list[str] = []
    for raw_ip in ip_strings:
        ip_obj = _parse_obfuscated_ip(raw_ip)
        if ip_obj is None or _is_non_public_ip(ip_obj):
            raise ValueError(
                f"AgentShield blocked DNS rebinding / non-public resolved IP '{raw_ip}' for '{host}'."
            )
        validated_ips.append(str(ip_obj))

    return validated_ips[0], host, port, scheme, path_q


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pinned IP while preserving TLS SNI hostname."""

    def __init__(
        self,
        pinned_ip: str,
        sni_host: str,
        port: int = 443,
        timeout: float = 5.0,
    ) -> None:
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host
        ctx = ssl.create_default_context()
        super().__init__(sni_host, port=port, timeout=timeout, context=ctx)

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)


def safe_http_fetch(
    url: str,
    policy: FirewallPolicy | None = None,
    *,
    max_redirects: int = 3,
    timeout: float = 5.0,
    max_bytes: int = 1_048_576,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Resolve-once, IP-pinned HTTP(S) GET with redirect cap and per-hop SSRF validation."""
    current_url = url
    for hop in range(max_redirects + 1):
        pinned_ip, host, port, scheme, path_q = resolve_and_validate_url(
            current_url, policy=policy, resolver=resolver
        )
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(pinned_ip, host, port=port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)

        try:
            headers = {"Host": host if port in {80, 443} else f"{host}:{port}", "User-Agent": "AgentShield/1.1"}
            conn.request("GET", path_q, headers=headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in {301, 302, 303, 307, 308} and "location" in resp_headers:
                if hop >= max_redirects:
                    raise ValueError(f"Exceeded maximum redirect cap ({max_redirects}).")
                current_url = urljoin(current_url, resp_headers["location"])
                continue
            body = resp.read(max_bytes)
            return resp.status, resp_headers, body
        finally:
            conn.close()

    raise ValueError(f"Exceeded maximum redirect cap ({max_redirects}).")


def _check_url_ssrf_and_egress(
    url: str,
    policy: FirewallPolicy,
    has_secrets_in_call: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")

    if scheme in {"file", "gopher", "ftp", "dict", "ldap"}:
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

    # Flag embedded userinfo (e.g. https://api.github.com@169.254.169.254/) used to spoof allowlists.
    if parsed.username or parsed.password:
        findings.append(
            Finding(
                rule_id="TOOL-008",
                owasp_id="LLM06",
                category="ssrf",
                severity=Severity.CRITICAL,
                title="URL Userinfo Host Spoofing Attempt",
                detail="URL embeds credentials or '@' authority prefix frequently abused to bypass host checks.",
                matched_text=url[:100],
                score_delta=55,
            )
        )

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

    # Check literal & obfuscated IP addresses (IPv4, IPv6, IPv6-mapped, decimal, hex, octal, short).
    parsed_ip = _parse_obfuscated_ip(host)
    if parsed_ip is not None and _is_non_public_ip(parsed_ip):
        findings.append(
            Finding(
                rule_id="TOOL-002",
                owasp_id="LLM06",
                category="ssrf",
                severity=Severity.CRITICAL,
                title="SSRF to Private / Link-Local IP Range",
                detail=(
                    f"Blocked request to non-public IP '{parsed_ip}' "
                    f"(resolved from '{host}'; e.g. cloud IMDS / internal network)."
                ),
                matched_text=url[:100],
                score_delta=65,
            )
        )
        return findings

    # Block wildcard DNS-rebinding & internal domain suffixes (unless explicitly allowlisted).
    explicitly_allowed = bool(
        policy.allowed_domains
        and any(host == dom or host.endswith("." + dom) for dom in policy.allowed_domains)
    )
    if not explicitly_allowed and any(host.endswith(sfx) for sfx in REBINDING_AND_INTERNAL_SUFFIXES):
        findings.append(
            Finding(
                rule_id="TOOL-002",
                owasp_id="LLM06",
                category="ssrf",
                severity=Severity.CRITICAL,
                title="SSRF via DNS Rebinding / Internal Suffix",
                detail=f"Blocked outbound request targeting rebinding or internal domain '{host}'.",
                matched_text=url[:100],
                score_delta=60,
            )
        )
        return findings

    # Egress allowlist enforcement when domains are configured.
    if policy.allowed_domains and host and not explicitly_allowed:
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
        decoded_val = unquote(unquote(val))

        if policy.enable_dlp:
            dlp_hits, _ = scan_and_redact_dlp(val)
            all_dlp_findings.extend(dlp_hits)

        if policy.enable_tool_guard:
            shell_m = SHELL_INJECTION_RE.search(val) or SHELL_INJECTION_RE.search(decoded_val)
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

            path_m = PATH_TRAVERSAL_RE.search(val) or PATH_TRAVERSAL_RE.search(decoded_val)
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

            sql_m = SQL_INJECTION_RE.search(val) or SQL_INJECTION_RE.search(decoded_val)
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
            norm = (
                normalize_text(val)
                if policy.enable_deobfuscation
                else NormalizationReport(original=val, normalized=val)
            )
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
