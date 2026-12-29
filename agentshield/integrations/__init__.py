"""Zero-dependency ecosystem integrations for AgentShield."""

from .mcp import MCPFirewall, MCPStdioProxy, MCPToolsAuditResult
from .openai_agents import (
    AgentShieldGuardrail,
    GuardrailDecision,
    create_openai_input_guardrail,
    create_openai_output_guardrail,
    extract_text_from_agents_input,
    guard_openai_tool,
)

__all__ = [
    "AgentShieldGuardrail",
    "GuardrailDecision",
    "MCPFirewall",
    "MCPStdioProxy",
    "MCPToolsAuditResult",
    "create_openai_input_guardrail",
    "create_openai_output_guardrail",
    "extract_text_from_agents_input",
    "guard_openai_tool",
]
