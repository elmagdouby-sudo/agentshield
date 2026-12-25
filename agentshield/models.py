"""Core data models and enumerations for AgentShield."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


@dataclass
class Finding:
    rule_id: str
    owasp_id: str
    category: str
    severity: Severity
    title: str
    detail: str
    matched_text: str = ""
    span: tuple[int, int] | None = None
    score_delta: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class NormalizationReport:
    original: str
    normalized: str
    techniques_detected: list[str] = field(default_factory=list)
    decoded_payloads: list[dict[str, str]] = field(default_factory=list)
    invisible_char_count: int = 0
    homoglyph_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InspectionResult:
    action: Action
    risk_score: int
    latency_ms: float
    findings: list[Finding] = field(default_factory=list)
    sanitized_text: str = ""
    normalization: NormalizationReport | None = None
    stage_timings_ms: dict[str, float] = field(default_factory=dict)
    owasp_categories: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_text": self.sanitized_text,
            "normalization": self.normalization.to_dict() if self.normalization else None,
            "stage_timings_ms": {
                k: round(v, 3) for k, v in self.stage_timings_ms.items()
            },
            "owasp_categories": self.owasp_categories,
        }


@dataclass
class ToolCallResult:
    tool_name: str
    action: Action
    risk_score: int
    latency_ms: float
    findings: list[Finding] = field(default_factory=list)
    sanitized_args: dict[str, Any] = field(default_factory=dict)
    policy_rule: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "action": self.action.value,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
            "sanitized_args": self.sanitized_args,
            "policy_rule": self.policy_rule,
        }


class SecurityPolicyViolation(Exception):
    """Raised when a protected agent tool call is blocked by AgentShield."""

    def __init__(self, result: ToolCallResult) -> None:
        self.result = result
        reasons = ", ".join(f.rule_id for f in result.findings) or result.policy_rule
        super().__init__(
            f"AgentShield blocked tool '{result.tool_name}' "
            f"(risk={result.risk_score}, action={result.action.value}, rules={reasons})"
        )
