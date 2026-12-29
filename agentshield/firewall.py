"""Unified AgentFirewall orchestrating all 4 inspection stages and SDK decorators."""

from __future__ import annotations

import functools
import inspect
import time
from collections.abc import Callable
from typing import Any, TypeVar

from .dlp import scan_and_redact_dlp
from .injection import analyze_injection
from .models import (
    Action,
    Finding,
    InspectionResult,
    NormalizationReport,
    SecurityPolicyViolation,
    Severity,
    ToolCallResult,
)
from .normalizer import normalize_text
from .tool_guard import FirewallPolicy, inspect_tool_invocation

F = TypeVar("F", bound=Callable[..., Any])


class AgentFirewall:
    """Sub-millisecond, zero-dependency security firewall for AI agents."""

    def __init__(self, policy: FirewallPolicy | None = None) -> None:
        self.policy = policy or FirewallPolicy.strict()

    def inspect_input(self, text: str) -> InspectionResult:
        """Run Stage 1 (De-obfuscation), Stage 2 (Injection), and Stage 3 (DLP)."""
        t_start = time.perf_counter()
        timings: dict[str, float] = {}
        findings: list[Finding] = []

        # Stage 1: Canonicalization & De-obfuscation
        t0 = time.perf_counter()
        if self.policy.enable_deobfuscation:
            norm = normalize_text(text)
        else:
            norm = NormalizationReport(original=text, normalized=text)
        timings["normalizer"] = (time.perf_counter() - t0) * 1000.0

        # Stage 2: Prompt Injection & Jailbreak Analysis
        t1 = time.perf_counter()
        if self.policy.enable_injection_guard:
            findings.extend(analyze_injection(norm))
        timings["injection"] = (time.perf_counter() - t1) * 1000.0

        # Stage 3: Secret & PII DLP
        t2 = time.perf_counter()
        sanitized_text = norm.normalized
        dlp_findings: list[Finding] = []
        if self.policy.enable_dlp:
            dlp_findings, sanitized_text = scan_and_redact_dlp(norm.normalized)
            findings.extend(dlp_findings)
        timings["dlp"] = (time.perf_counter() - t2) * 1000.0

        risk_score = min(100, sum(f.score_delta for f in findings))
        has_injection = any(
            f.category
            in {
                "prompt_injection",
                "jailbreak",
                "indirect_injection",
                "system_prompt_leakage",
                "data_exfiltration",
                "obfuscation",
            }
            for f in findings
        )
        has_critical_injection = any(
            f.severity == Severity.CRITICAL and f.category != "sensitive_data"
            for f in findings
        )

        if has_critical_injection or (has_injection and risk_score >= self.policy.block_threshold):
            action = Action.BLOCK
        elif dlp_findings and self.policy.redact_on_dlp:
            action = Action.REDACT
        elif risk_score >= self.policy.block_threshold:
            action = Action.BLOCK
        else:
            action = Action.ALLOW

        owasp = sorted({f.owasp_id for f in findings})
        total_ms = (time.perf_counter() - t_start) * 1000.0

        return InspectionResult(
            action=action,
            risk_score=risk_score,
            latency_ms=total_ms,
            findings=findings,
            sanitized_text=sanitized_text,
            normalization=norm,
            stage_timings_ms=timings,
            owasp_categories=owasp,
        )

    def inspect_output(self, text: str) -> InspectionResult:
        """Inspect agent responses before returning to the user (DLP + exfiltration)."""
        return self.inspect_input(text)

    def inspect_tool_call(self, tool_name: str, args: dict[str, Any]) -> ToolCallResult:
        """Run Stage 4: Tool-call policy and argument security firewall."""
        return inspect_tool_invocation(tool_name, args, self.policy)

    def protect_tool(self, name: str | None = None) -> Callable[[F], F]:
        """Decorator enforcing AgentShield policy on sync and async agent tools."""

        def decorator(fn: F) -> F:
            tool_label = name or fn.__name__
            sig = inspect.signature(fn)

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    bound = sig.bind_partial(*args, **kwargs)
                    bound.apply_defaults()
                    result = self.inspect_tool_call(tool_label, dict(bound.arguments))
                    if result.action in {Action.BLOCK, Action.REQUIRE_APPROVAL}:
                        raise SecurityPolicyViolation(result)
                    if result.action == Action.REDACT:
                        return await fn(**result.sanitized_args)
                    return await fn(*args, **kwargs)

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                result = self.inspect_tool_call(tool_label, dict(bound.arguments))
                if result.action in {Action.BLOCK, Action.REQUIRE_APPROVAL}:
                    raise SecurityPolicyViolation(result)
                if result.action == Action.REDACT:
                    return fn(**result.sanitized_args)
                return fn(*args, **kwargs)

            return sync_wrapper  # type: ignore[return-value]

        return decorator
