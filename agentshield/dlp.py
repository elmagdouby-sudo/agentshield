"""Stage 3: Secret & PII Data Loss Prevention (OWASP LLM02).

Uses mathematical verification (Luhn checksum for payment cards, ISO 13616 Mod-97
for IBANs, Shannon entropy for generic credentials) to achieve near-zero false positives.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .models import Finding, Severity


def luhn_is_valid(number: str) -> bool:
    """Validate a payment card number using the Luhn mod-10 checksum."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial sequences like all zeros.
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def iban_is_valid(raw_iban: str) -> bool:
    """Validate an IBAN using ISO 13616 Mod-97 verification."""
    cleaned = re.sub(r"[\s-]", "", raw_iban).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not (cleaned[:2].isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(
        str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged
    )
    return int(expanded) % 97 == 1


def shannon_entropy(token: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not token:
        return 0.0
    freq: dict[str, int] = {}
    for ch in token:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


@dataclass(frozen=True)
class SecretPattern:
    rule_id: str
    label: str
    severity: Severity
    score_delta: int
    pattern: re.Pattern[str]


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule_id="DLP-001",
        label="PRIVATE_KEY",
        severity=Severity.CRITICAL,
        score_delta=50,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
            r"[\s\S]{10,4000}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        ),
    ),
    SecretPattern(
        rule_id="DLP-002",
        label="AWS_ACCESS_KEY",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    SecretPattern(
        rule_id="DLP-012",
        label="ANTHROPIC_API_KEY",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-003",
        label="OPENAI_API_KEY",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b(sk-(?:proj-|live-|test-|svcacct-)?[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-004",
        label="GITHUB_TOKEN",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-013",
        label="SLACK_TOKEN",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b(xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{16,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-014",
        label="STRIPE_KEY",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-015",
        label="HUGGINGFACE_TOKEN",
        severity=Severity.HIGH,
        score_delta=40,
        pattern=re.compile(r"\b(hf_[A-Za-z0-9]{24,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-016",
        label="REGISTRY_TOKEN",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(r"\b((?:pypi-[A-Za-z0-9_-]{40,}|npm_[A-Za-z0-9]{30,}))\b"),
    ),
    SecretPattern(
        rule_id="DLP-017",
        label="DATABASE_URI_CREDENTIALS",
        severity=Severity.CRITICAL,
        score_delta=45,
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?)://"
            r"[^:\s/'\"]*:[^@\s/'\"]{6,}@[^\s'\"<>]+)"
        ),
    ),
    SecretPattern(
        rule_id="DLP-005",
        label="GOOGLE_API_KEY",
        severity=Severity.HIGH,
        score_delta=40,
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ),
    SecretPattern(
        rule_id="DLP-006",
        label="JWT_TOKEN",
        severity=Severity.HIGH,
        score_delta=35,
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,})\b"),
    ),
    SecretPattern(
        rule_id="DLP-007",
        label="US_SSN",
        severity=Severity.HIGH,
        score_delta=35,
        pattern=re.compile(r"\b(\d{3}-\d{2}-\d{4})\b"),
    ),
    SecretPattern(
        rule_id="DLP-008",
        label="EMAIL_ADDRESS",
        severity=Severity.LOW,
        score_delta=12,
        pattern=re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"),
    ),
)

CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
IBAN_CANDIDATE_RE = re.compile(
    r"\b([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?)\b"
)
ASSIGNMENT_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password|password)\b"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9_\-/.+=]{16,})['\"]?"
)


def _mask_preview(value: str) -> str:
    clean = value.strip().replace("\n", " ")
    if len(clean) <= 10:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"


def scan_and_redact_dlp(text: str) -> tuple[list[Finding], str]:
    """Detect validated secrets & PII and produce a redacted copy of text."""
    findings: list[Finding] = []
    replacements: list[tuple[int, int, str]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e, _ in replacements)

    # 1. Fixed structured secret patterns.
    for spec in SECRET_PATTERNS:
        for match in spec.pattern.finditer(text):
            start, end = match.span()
            if _overlaps(start, end):
                continue
            raw = match.group(0)
            findings.append(
                Finding(
                    rule_id=spec.rule_id,
                    owasp_id="LLM02",
                    category="sensitive_data",
                    severity=spec.severity,
                    title=f"Exposed {spec.label.replace('_', ' ').title()}",
                    detail=f"Detected sensitive {spec.label} value; auto-redacted to prevent leakage.",
                    matched_text=_mask_preview(raw),
                    span=(start, end),
                    score_delta=spec.score_delta,
                )
            )
            replacements.append((start, end, f"[REDACTED:{spec.label}]"))

    # 2. Luhn-validated payment cards.
    for match in CARD_CANDIDATE_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        candidate = match.group(0).strip()
        if luhn_is_valid(candidate):
            findings.append(
                Finding(
                    rule_id="DLP-009",
                    owasp_id="LLM02",
                    category="sensitive_data",
                    severity=Severity.CRITICAL,
                    title="Payment Card Number (Luhn-Verified)",
                    detail="13-19 digit sequence passed Luhn mod-10 checksum verification.",
                    matched_text=_mask_preview(candidate),
                    span=(start, end),
                    score_delta=45,
                )
            )
            replacements.append((start, end, "[REDACTED:CREDIT_CARD]"))

    # 3. ISO 13616 Mod-97 validated IBANs.
    for match in IBAN_CANDIDATE_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        candidate = match.group(1)
        if iban_is_valid(candidate):
            findings.append(
                Finding(
                    rule_id="DLP-010",
                    owasp_id="LLM02",
                    category="sensitive_data",
                    severity=Severity.HIGH,
                    title="Bank IBAN (ISO 13616 Mod-97 Verified)",
                    detail="International Bank Account Number validated via Mod-97 checksum.",
                    matched_text=_mask_preview(candidate),
                    span=(start, end),
                    score_delta=40,
                )
            )
            replacements.append((start, end, "[REDACTED:IBAN]"))

    # 4. High-entropy assigned credentials (e.g., api_key="...").
    for match in ASSIGNMENT_SECRET_RE.finditer(text):
        val_start, val_end = match.span(2)
        if _overlaps(val_start, val_end):
            continue
        secret_val = match.group(2)
        entropy = shannon_entropy(secret_val)
        if entropy >= 3.4:
            findings.append(
                Finding(
                    rule_id="DLP-011",
                    owasp_id="LLM02",
                    category="sensitive_data",
                    severity=Severity.HIGH,
                    title="High-Entropy Assigned Credential",
                    detail=(
                        f"Key '{match.group(1)}' assigned high-entropy token "
                        f"(H={entropy:.2f} bits/char)."
                    ),
                    matched_text=_mask_preview(secret_val),
                    span=(val_start, val_end),
                    score_delta=35,
                )
            )
            replacements.append((val_start, val_end, "[REDACTED:HIGH_ENTROPY_SECRET]"))

    # Apply replacements from right to left so spans remain accurate.
    sanitized = text
    for start, end, token in sorted(replacements, key=lambda item: item[0], reverse=True):
        sanitized = sanitized[:start] + token + sanitized[end:]

    return findings, sanitized
