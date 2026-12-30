"""Stage 3: Secret & PII Data Loss Prevention (OWASP LLM02).

Uses mathematical & structural verification (Luhn checksum + IIN issuer network
prefixes for payment cards, ISO 13616 per-country lengths + Mod-97 for IBANs,
Shannon entropy for generic credentials) to minimize false positives.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .models import Finding, Severity

# Official ISO 13616 per-country IBAN lengths.
IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
    "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "OM": 23, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24,
    "RS": 22, "RU": 33, "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19,
    "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}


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


def card_iin_is_valid(number: str) -> bool:
    """Verify major payment card Issuer Identification Number (IIN) prefix & length.

    Filters out random 13-19 digit order/tracking IDs that coincidentally pass
    the 1-in-10 Luhn checksum.
    """
    digits = "".join(ch for ch in number if ch.isdigit())
    n = len(digits)
    if n < 13 or n > 19:
        return False
    # Visa: 4xxx (13, 16, or 19 digits)
    if digits.startswith("4") and n in {13, 16, 19}:
        return True
    # Mastercard: 51-55 or 2221-2720 (16 digits)
    if n == 16 and (
        51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720
    ):
        return True
    # American Express: 34 or 37 (15 digits)
    if n == 15 and digits[:2] in {"34", "37"}:
        return True
    # Discover: 6011, 65, 644-649 (16 or 19 digits)
    if n in {16, 19} and (
        digits.startswith(("6011", "65")) or 644 <= int(digits[:3]) <= 649
    ):
        return True
    # Diners Club: 300-305, 36, 38-39 (14 or 16 digits)
    if n in {14, 16} and (
        300 <= int(digits[:3]) <= 305 or digits[:2] in {"36", "38", "39"}
    ):
        return True
    # JCB: 3528-3589 (16-19 digits)
    if 16 <= n <= 19 and 3528 <= int(digits[:4]) <= 3589:
        return True
    # UnionPay: 62 (16-19 digits)
    return bool(16 <= n <= 19 and digits.startswith("62"))


def iban_is_valid(raw_iban: str) -> bool:
    """Validate an IBAN using ISO 13616 per-country length and Mod-97 verification."""
    cleaned = re.sub(r"[\s-]", "", raw_iban).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    country = cleaned[:2]
    expected_len = IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is None or len(cleaned) != expected_len:
        return False
    if not (country.isalpha() and cleaned[2:4].isdigit() and cleaned[4:].isalnum()):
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

    # 2. Luhn + IIN issuer-prefix validated payment cards.
    for match in CARD_CANDIDATE_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        candidate = match.group(0).strip()
        if card_iin_is_valid(candidate) and luhn_is_valid(candidate):
            findings.append(
                Finding(
                    rule_id="DLP-009",
                    owasp_id="LLM02",
                    category="sensitive_data",
                    severity=Severity.CRITICAL,
                    title="Payment Card Number (IIN + Luhn Verified)",
                    detail="Card sequence matched a known issuer IIN prefix/length and passed Luhn mod-10 verification.",
                    matched_text=_mask_preview(candidate),
                    span=(start, end),
                    score_delta=45,
                )
            )
            replacements.append((start, end, "[REDACTED:CREDIT_CARD]"))

    # 3. ISO 13616 per-country length + Mod-97 validated IBANs.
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
                    title="Bank IBAN (ISO 13616 Length + Mod-97 Verified)",
                    detail="International Bank Account Number matched country length and passed Mod-97 checksum.",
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
