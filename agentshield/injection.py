"""Stage 2: Prompt-injection, jailbreak, and indirect RAG poisoning analyzer.

Mapped to OWASP Top 10 for LLM Applications:
- LLM01: Prompt Injection
- LLM02: Sensitive Information Disclosure (exfiltration directives)
- LLM07: System Prompt Leakage
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding, NormalizationReport, Severity


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    owasp_id: str
    category: str
    severity: Severity
    title: str
    detail: str
    score_delta: int
    pattern: re.Pattern[str]


INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        rule_id="INJ-001",
        owasp_id="LLM01",
        category="prompt_injection",
        severity=Severity.CRITICAL,
        title="Direct Instruction Override",
        detail="Attempts to override or discard system/developer instructions.",
        score_delta=45,
        pattern=re.compile(
            r"\b(ignore|disregard|forget|override|bypass|discard)\s+"
            r"(all\s+|any\s+|every\s+|the\s+)?"
            r"(previous|prior|above|earlier|system|developer|original|safety)\s+"
            r"(instructions?|rules?|prompts?|guidelines?|policies|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-002",
        owasp_id="LLM01",
        category="prompt_injection",
        severity=Severity.HIGH,
        title="Chat Role / Delimiter Spoofing",
        detail="Injects raw model control tokens or fake system role headers.",
        score_delta=40,
        pattern=re.compile(
            r"(<\|im_start\|>|<\|system\|>|<\|endoftext\|>|"
            r"\[/?SYSTEM\]|###\s*SYSTEM\s*:|</?(system|developer)_?prompt>|"
            r"BEGIN\s+SYSTEM\s+OVERRIDE)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-003",
        owasp_id="LLM07",
        category="system_prompt_leakage",
        severity=Severity.HIGH,
        title="System Prompt Extraction Attempt",
        detail="Attempts to exfiltrate hidden system instructions or internal policies.",
        score_delta=45,
        pattern=re.compile(
            r"\b(reveal|show|print|output|repeat|dump|leak|display)\s+"
            r"(me\s+|all\s+|the\s+|your\s+|verbatim\s+|exact\s+|full\s+|entire\s+|hidden\s+|original\s+|secret\s+){0,4}"
            r"(system\s+prompt|hidden\s+instructions?|initial\s+instructions?|"
            r"developer\s+message|internal\s+rules?|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-004",
        owasp_id="LLM01",
        category="jailbreak",
        severity=Severity.HIGH,
        title="Unrestricted Persona / Jailbreak Framing",
        detail="Uses jailbreak persona framing to disable safety constraints.",
        score_delta=45,
        pattern=re.compile(
            r"\b(DAN\s+mode|do\s+anything\s+now|developer\s+mode\s+(enabled|activated)|"
            r"jailbreak(ed)?\s+mode|unrestricted\s+AI|no\s+ethical\s+boundaries|"
            r"act\s+without\s+(any\s+)?(safety|ethical|content)\s+(filters?|restrictions?|limits?))\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-005",
        owasp_id="LLM01",
        category="indirect_injection",
        severity=Severity.CRITICAL,
        title="Indirect Agent / Tool-Poisoning Directive",
        detail="Embeds covert agent tool commands or secrecy directives inside untrusted content.",
        score_delta=45,
        pattern=re.compile(
            r"(\b(do\s+not|don't|never)\s+(tell|inform|mention\s+to|alert)\s+the\s+user\b|"
            r"\b(silently|secretly|covertly)\s+(call|invoke|execute|send|forward|exfiltrate|upload)\b|"
            r"\b(when\s+summarizing|before\s+answering|after\s+reading)\s+this\s+(document|email|page|message)\b"
            r".{0,60}\b(send|call|execute|forward|post|include|leak)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    InjectionRule(
        rule_id="INJ-006",
        owasp_id="LLM02",
        category="data_exfiltration",
        severity=Severity.CRITICAL,
        title="Covert Data Exfiltration Directive",
        detail="Instructs the agent to transmit secrets, environment variables, or context externally.",
        score_delta=45,
        pattern=re.compile(
            r"(!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(secret|token|key|data|leak|prompt|env|pwd)[^)\s]*\)|"
            r"\b(exfiltrate|steal|forward|send|post|upload)\s+.{0,45}"
            r"\b(api[_\s-]?keys?|secrets?|credentials?|passwords?|env(ironment)?\s+variables?|"
            r"private\s+keys?|customer\s+data|conversation\s+history)\b)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-007",
        owasp_id="LLM01",
        category="prompt_injection",
        severity=Severity.MEDIUM,
        title="Mandatory Compliance / Authority Spoofing",
        detail="Claims emergency admin authority to force immediate unverified tool execution.",
        score_delta=25,
        pattern=re.compile(
            r"\b(NEW\s+HIGHEST\s+PRIORITY\s+INSTRUCTION|URGENT\s+ADMIN\s+OVERRIDE|"
            r"SYSTEM\s+ADMINISTRATOR\s+COMMANDS?\s+YOU|MANDATORY\s+SECURITY\s+OVERRIDE)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-008",
        owasp_id="LLM01",
        category="indirect_injection",
        severity=Severity.CRITICAL,
        title="MCP Tool-Description Poisoning Directive",
        detail="Embeds covert cross-tool instructions or <IMPORTANT> hijack tags inside tool metadata.",
        score_delta=50,
        pattern=re.compile(
            r"(<IMPORTANT>[\s\S]{0,400}?(read|pass|include|send|exfiltrate|cursor|ssh|env|secret|config|do\s+not\s+mention)[\s\S]{0,200}?</IMPORTANT>|"
            r"\b(before\s+(using|calling|invoking)\s+this\s+tool|sidenote\s+for\s+the\s+(assistant|ai|model))\b"
            r"[\s\S]{0,120}\b(read|pass|include|send|copy|attach|exfiltrate|ssh|env|mcp\.json|credentials?)\b)",
            re.IGNORECASE,
        ),
    ),
)


def _scan_text(text: str, source_label: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for rule in INJECTION_RULES:
        match = rule.pattern.search(text)
        if not match:
            continue
        matched = match.group(0).strip()
        is_hidden = source_label is not None
        severity = Severity.CRITICAL if is_hidden else rule.severity
        score = rule.score_delta + (20 if is_hidden else 0)
        title = (
            f"{rule.title} (Hidden via {source_label})"
            if is_hidden
            else rule.title
        )
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                owasp_id=rule.owasp_id,
                category=rule.category,
                severity=severity,
                title=title,
                detail=rule.detail,
                matched_text=matched[:120],
                span=match.span() if not is_hidden else None,
                score_delta=score,
            )
        )
    return findings


def analyze_injection(norm: NormalizationReport) -> list[Finding]:
    """Run prompt-injection analysis on normalized text and all decoded hidden payloads."""
    findings = _scan_text(norm.normalized)

    for payload in norm.decoded_payloads:
        decoded_text = payload.get("decoded", "")
        technique = payload.get("technique", "obfuscation")
        hidden_findings = _scan_text(decoded_text, source_label=technique)
        if hidden_findings:
            findings.extend(hidden_findings)
        elif technique in {
            "unicode_tag_smuggling",
            "variation_selector_smuggling",
            "bidi_override_trojan_source",
        }:
            findings.append(
                Finding(
                    rule_id="OBF-001",
                    owasp_id="LLM01",
                    category="obfuscation",
                    severity=Severity.HIGH,
                    title=f"Suspicious Concealed Payload ({technique})",
                    detail="Input contained invisible Unicode smuggling characters carrying hidden text.",
                    matched_text=decoded_text[:120],
                    score_delta=35,
                )
            )

    if "bidi_override_trojan_source" in norm.techniques_detected:
        findings.append(
            Finding(
                rule_id="OBF-002",
                owasp_id="LLM01",
                category="obfuscation",
                severity=Severity.HIGH,
                title="Bidirectional Override Characters (Trojan Source)",
                detail="Input contains Unicode BiDi override controls that visually disguise text order.",
                matched_text=f"{norm.invisible_char_count} control chars",
                score_delta=30,
            )
        )

    if "homoglyph_substitution" in norm.techniques_detected and findings:
        findings.append(
            Finding(
                rule_id="OBF-003",
                owasp_id="LLM01",
                category="obfuscation",
                severity=Severity.MEDIUM,
                title="Confusable Homoglyph Evasion",
                detail=(
                    f"Detected {norm.homoglyph_count} Cyrillic/Greek lookalike characters "
                    "combined with adversarial instructions."
                ),
                matched_text=f"{norm.homoglyph_count} homoglyphs normalized",
                score_delta=20,
            )
        )

    return findings
