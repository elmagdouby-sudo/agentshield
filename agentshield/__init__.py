"""AgentShield: Zero-dependency, sub-millisecond security firewall for AI agents & MCP."""

from .benchmark import (
    encode_unicode_tags,
    encode_variation_selectors,
    get_redteam_scenarios,
    run_benchmark,
    run_stress_benchmark,
)
from .dlp import (
    IBAN_COUNTRY_LENGTHS,
    card_iin_is_valid,
    iban_is_valid,
    luhn_is_valid,
    scan_and_redact_dlp,
    shannon_entropy,
)
from .firewall import AgentFirewall
from .integrations import (
    AgentShieldGuardrail,
    GuardrailDecision,
    MCPFirewall,
    MCPStdioProxy,
    MCPToolsAuditResult,
    create_openai_input_guardrail,
    create_openai_output_guardrail,
    extract_text_from_agents_input,
    guard_openai_tool,
)
from .models import (
    Action,
    Finding,
    InspectionResult,
    NormalizationReport,
    SecurityPolicyViolation,
    Severity,
    ToolCallResult,
)
from .normalizer import normalize_text, sanitize_for_log
from .sarif import to_sarif
from .scanner import FileScanResult, LocatedFinding, scan_path
from .tool_guard import FirewallPolicy, resolve_and_validate_url, safe_http_fetch

__all__ = [
    "IBAN_COUNTRY_LENGTHS",
    "Action",
    "AgentFirewall",
    "AgentShieldGuardrail",
    "FileScanResult",
    "Finding",
    "FirewallPolicy",
    "GuardrailDecision",
    "InspectionResult",
    "LocatedFinding",
    "MCPFirewall",
    "MCPStdioProxy",
    "MCPToolsAuditResult",
    "NormalizationReport",
    "SecurityPolicyViolation",
    "Severity",
    "ToolCallResult",
    "card_iin_is_valid",
    "create_openai_input_guardrail",
    "create_openai_output_guardrail",
    "encode_unicode_tags",
    "encode_variation_selectors",
    "extract_text_from_agents_input",
    "get_redteam_scenarios",
    "guard_openai_tool",
    "iban_is_valid",
    "luhn_is_valid",
    "normalize_text",
    "resolve_and_validate_url",
    "run_benchmark",
    "run_stress_benchmark",
    "safe_http_fetch",
    "sanitize_for_log",
    "scan_and_redact_dlp",
    "scan_path",
    "shannon_entropy",
    "to_sarif",
]
__version__ = "1.1.0"
