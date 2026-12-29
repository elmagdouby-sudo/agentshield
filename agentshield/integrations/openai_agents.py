"""Drop-in Guardrails for the OpenAI Agents SDK (`openai-agents`).

Zero hard dependency on `openai-agents`:
- When `agents` (from `openai-agents`) is installed, `create_openai_input_guardrail`
  and `create_openai_output_guardrail` return native `InputGuardrail` / `OutputGuardrail`
  instances producing native `GuardrailFunctionOutput`.
- When `openai-agents` is not installed, they return lightweight duck-typed
  equivalents with the identical `.name`, `.guardrail_function(ctx, agent, data)`,
  `.tripwire_triggered`, and `.output_info` interface so your guardrails stay
  100% testable with zero external dependencies.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

from ..firewall import AgentFirewall
from ..models import Action, InspectionResult

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class GuardrailDecision:
    """Duck-typed equivalent of `agents.GuardrailFunctionOutput`."""

    output_info: dict[str, Any]
    tripwire_triggered: bool


@dataclass
class AgentShieldGuardrail:
    """Duck-typed equivalent of `agents.InputGuardrail` / `agents.OutputGuardrail`."""

    name: str
    guardrail_function: Callable[..., Any]
    direction: str = "input"

    async def run(self, ctx: Any, agent: Any, data: Any) -> Any:
        return await self.guardrail_function(ctx, agent, data)


def extract_text_from_agents_input(data: Any) -> str:
    """Extract all inspectable text from OpenAI Agents SDK input or output payloads.

    Supports:
    - Plain strings
    - OpenAI Responses / Agents SDK message lists (`list[TResponseInputItem]`)
    - Nested dicts with `content`, `text`, `output_text`, `input_text`, or `arguments`
    - Pydantic / dataclass objects exposing `model_dump()` or `to_dict()`
    """
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if hasattr(data, "model_dump") and callable(data.model_dump):
        return extract_text_from_agents_input(data.model_dump())
    if hasattr(data, "to_dict") and callable(data.to_dict):
        return extract_text_from_agents_input(data.to_dict())
    if isinstance(data, dict):
        parts: list[str] = []
        for key in ("content", "text", "output_text", "input_text", "arguments", "message"):
            if key in data and data[key] is not None:
                extracted = extract_text_from_agents_input(data[key])
                if extracted:
                    parts.append(extracted)
        if not parts:
            for val in data.values():
                if isinstance(val, (str, dict, list, tuple)):
                    extracted = extract_text_from_agents_input(val)
                    if extracted:
                        parts.append(extracted)
        return "\n".join(parts)
    if isinstance(data, (list, tuple)):
        parts = [extract_text_from_agents_input(item) for item in data]
        return "\n".join(p for p in parts if p)
    return str(data)


def _make_guardrail_output(result: InspectionResult, tripwire: bool) -> Any:
    info = {
        "action": result.action.value,
        "risk_score": result.risk_score,
        "latency_ms": round(result.latency_ms, 3),
        "owasp_categories": result.owasp_categories,
        "sanitized_text": result.sanitized_text,
        "findings": [f.to_dict() for f in result.findings],
    }
    try:
        from agents import GuardrailFunctionOutput  # type: ignore[import-not-found]

        return GuardrailFunctionOutput(output_info=info, tripwire_triggered=tripwire)
    except ImportError:
        return GuardrailDecision(output_info=info, tripwire_triggered=tripwire)


def create_openai_input_guardrail(
    firewall: AgentFirewall | None = None,
    *,
    block_on_redact: bool = False,
    name: str = "agentshield_input_guardrail",
) -> Any:
    """Build an OpenAI Agents SDK `InputGuardrail` backed by AgentShield.

    Example:
        ```python
        from agents import Agent
        from agentshield import AgentFirewall
        from agentshield.integrations.openai_agents import create_openai_input_guardrail

        agent = Agent(
            name="Assistant",
            instructions="You are a helpful assistant.",
            input_guardrails=[create_openai_input_guardrail(AgentFirewall())],
        )
        ```
    """
    fw = firewall or AgentFirewall()

    async def _input_guardrail(ctx: Any, agent: Any, user_input: Any) -> Any:
        text = extract_text_from_agents_input(user_input)
        res = fw.inspect_input(text)
        tripwire = res.action == Action.BLOCK or (
            block_on_redact and res.action == Action.REDACT
        )
        return _make_guardrail_output(res, tripwire)

    try:
        from agents import InputGuardrail  # type: ignore[import-not-found]

        return InputGuardrail(guardrail_function=_input_guardrail, name=name)
    except ImportError:
        return AgentShieldGuardrail(
            name=name,
            guardrail_function=_input_guardrail,
            direction="input",
        )


def create_openai_output_guardrail(
    firewall: AgentFirewall | None = None,
    *,
    block_on_redact: bool = True,
    name: str = "agentshield_output_guardrail",
) -> Any:
    """Build an OpenAI Agents SDK `OutputGuardrail` preventing secret/PII leakage."""
    fw = firewall or AgentFirewall()

    async def _output_guardrail(ctx: Any, agent: Any, agent_output: Any) -> Any:
        text = extract_text_from_agents_input(agent_output)
        res = fw.inspect_output(text)
        tripwire = res.action == Action.BLOCK or (
            block_on_redact and res.action == Action.REDACT
        )
        return _make_guardrail_output(res, tripwire)

    try:
        from agents import OutputGuardrail  # type: ignore[import-not-found]

        return OutputGuardrail(guardrail_function=_output_guardrail, name=name)
    except ImportError:
        return AgentShieldGuardrail(
            name=name,
            guardrail_function=_output_guardrail,
            direction="output",
        )


def guard_openai_tool(
    firewall: AgentFirewall | None = None,
    *,
    name: str | None = None,
) -> Callable[[F], F]:
    """Protect any sync or async function tool (composable with `@function_tool`)."""
    fw = firewall or AgentFirewall()
    return fw.protect_tool(name=name)
