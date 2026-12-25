"""AgentShield: Zero-dependency security firewall for AI agents."""

from .benchmark import encode_unicode_tags, get_redteam_scenarios, run_benchmark
from .dlp import iban_is_valid, luhn_is_valid, scan_and_redact_dlp, shannon_entropy
from .firewall import AgentFirewall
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
from .tool_guard import FirewallPolicy

__all__ = [
    "Action",
    "AgentFirewall",
    "Finding",
    "FirewallPolicy",
    "InspectionResult",
    "NormalizationReport",
    "SecurityPolicyViolation",
    "Severity",
    "ToolCallResult",
    "encode_unicode_tags",
    "get_redteam_scenarios",
    "iban_is_valid",
    "luhn_is_valid",
    "normalize_text",
    "run_benchmark",
    "scan_and_redact_dlp",
    "shannon_entropy",
]
__version__ = "1.0.0"
