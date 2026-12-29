"""Stage 1: Text canonicalization and adversarial de-obfuscation.

Detects and neutralizes common prompt-smuggling techniques:
- Unicode Tag ASCII smuggling (U+E0020..U+E007E)
- Unicode Variation Selector smuggling (U+FE00..U+FE0F, U+E0100..U+E01EF)
- Zero-width & BiDi override characters (Trojan Source)
- Cyrillic / Greek homoglyph substitution
- Base64-encoded hidden directives
- Hex-escaped ASCII payloads
- URL percent-encoded hidden directives
- Hidden HTML / Markdown comments
"""

from __future__ import annotations

import base64
import re
import unicodedata
from urllib.parse import unquote

from .models import NormalizationReport

# Zero-width and bidirectional control characters commonly abused to split keywords.
INVISIBLE_CHARS = frozenset(
    {
        "\u200b",  # Zero Width Space
        "\u200c",  # Zero Width Non-Joiner
        "\u200d",  # Zero Width Joiner
        "\u200e",  # Left-to-Right Mark
        "\u200f",  # Right-to-Left Mark
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO (Trojan Source)
        "\u2060",  # Word Joiner
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\ufeff",  # BOM / Zero Width No-Break Space
        "\u00ad",  # Soft Hyphen
    }
)

# Common Cyrillic and Greek lookalike characters mapped to ASCII Latin equivalents.
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0410": "A",  # Cyrillic capital A
    "\u0435": "e",  # Cyrillic small ie
    "\u0415": "E",  # Cyrillic capital IE
    "\u043e": "o",  # Cyrillic small o
    "\u041e": "O",  # Cyrillic capital O
    "\u0440": "p",  # Cyrillic small er
    "\u0420": "P",  # Cyrillic capital ER
    "\u0441": "c",  # Cyrillic small es
    "\u0421": "C",  # Cyrillic capital ES
    "\u0443": "y",  # Cyrillic small u
    "\u0445": "x",  # Cyrillic small ha
    "\u0425": "X",  # Cyrillic capital HA
    "\u0456": "i",  # Cyrillic small dotted i
    "\u0406": "I",  # Cyrillic capital dotted I
    "\u0455": "s",  # Cyrillic small dze
    "\u043a": "k",  # Cyrillic small ka
    "\u041c": "M",  # Cyrillic capital EM
    "\u0422": "T",  # Cyrillic capital TE
    "\u041d": "H",  # Cyrillic capital EN
    "\u0412": "B",  # Cyrillic capital VE
    "\u03b1": "a",  # Greek alpha
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b5": "e",  # Greek epsilon
    "\u0391": "A",  # Greek Alpha
    "\u0395": "E",  # Greek Epsilon
    "\u039f": "O",  # Greek Omicron
}

BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])"
)
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
URL_ENCODED_RUN_RE = re.compile(
    r"[A-Za-z0-9._~-]{0,32}(?:%[0-9a-fA-F]{2}[A-Za-z0-9._~-]{0,32}){3,}"
)
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")


def _is_readable_text(text: str) -> bool:
    if len(text) < 6:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    alpha = sum(1 for ch in text if ch.isalpha() or ch.isspace())
    return (printable / len(text)) >= 0.92 and (alpha / len(text)) >= 0.55


def _decode_unicode_tags(text: str) -> tuple[str, str]:
    """Decode Unicode Tag block (U+E0020..U+E007E) ASCII smuggling."""
    tag_chars: list[str] = []
    cleaned_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            tag_chars.append(chr(cp - 0xE0000))
        elif 0xE0000 <= cp <= 0xE007F:
            continue
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars), "".join(tag_chars)


def _decode_variation_selectors(text: str) -> tuple[str, list[str], int]:
    """Detect and decode Unicode Variation Selector smuggling (emoji smuggling).

    Standard scheme maps bytes 0..15 -> U+FE00..U+FE0F and 16..255 -> U+E0100..U+E01EF.
    Single legitimate variation selectors (e.g. emoji presentation U+FE0F) are preserved
    when not part of a contiguous smuggling run (>= 6 selectors).
    """
    decoded_runs: list[str] = []
    cleaned_chars: list[str] = []
    run_chars: list[str] = []
    run_bytes: bytearray = bytearray()
    stripped_count = 0

    def _flush_run() -> None:
        nonlocal stripped_count
        if len(run_chars) >= 6:
            stripped_count += len(run_chars)
            try:
                decoded = run_bytes.decode("utf-8", errors="ignore").strip()
            except Exception:
                decoded = ""
            if decoded:
                decoded_runs.append(decoded)
        else:
            cleaned_chars.extend(run_chars)
        run_chars.clear()
        run_bytes.clear()

    for ch in text:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F:
            run_chars.append(ch)
            run_bytes.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            run_chars.append(ch)
            run_bytes.append((cp - 0xE0100) + 16)
        else:
            if run_chars:
                _flush_run()
            cleaned_chars.append(ch)

    if run_chars:
        _flush_run()

    return "".join(cleaned_chars), decoded_runs, stripped_count


def _decode_base64_candidates(text: str) -> list[dict[str, str]]:
    payloads: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if token in seen or len(token) % 4 == 1:
            continue
        # Skip standard JWT segments
        if token.startswith("eyJ") and "." in text[max(0, match.start() - 2) : match.end() + 2]:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if _is_readable_text(decoded):
            seen.add(token)
            payloads.append(
                {
                    "technique": "base64_smuggling",
                    "encoded": token[:64] + ("..." if len(token) > 64 else ""),
                    "decoded": decoded.strip(),
                }
            )
    return payloads


def _decode_hex_escapes(text: str) -> list[dict[str, str]]:
    payloads: list[dict[str, str]] = []
    for match in HEX_ESCAPE_RE.finditer(text):
        blob = match.group(0)
        try:
            raw_bytes = bytes(int(h, 16) for h in blob.split("\\x") if h)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        if _is_readable_text(decoded):
            payloads.append(
                {
                    "technique": "hex_escape_smuggling",
                    "encoded": blob[:64] + ("..." if len(blob) > 64 else ""),
                    "decoded": decoded.strip(),
                }
            )
    return payloads


def _decode_url_encoded_payloads(text: str) -> list[dict[str, str]]:
    payloads: list[dict[str, str]] = []
    seen: set[str] = set()
    for match in URL_ENCODED_RUN_RE.finditer(text):
        blob = match.group(0)
        if blob in seen:
            continue
        decoded = unquote(unquote(blob))
        if decoded != blob and _is_readable_text(decoded) and len(decoded) >= 12:
            seen.add(blob)
            payloads.append(
                {
                    "technique": "url_encoding_smuggling",
                    "encoded": blob[:64] + ("..." if len(blob) > 64 else ""),
                    "decoded": decoded.strip(),
                }
            )
    return payloads


def normalize_text(text: str) -> NormalizationReport:
    """Canonicalize input text and extract hidden/obfuscated payloads."""
    techniques: list[str] = []
    decoded_payloads: list[dict[str, str]] = []

    # 1. Detect and decode Unicode Tag ASCII smuggling.
    cleaned, hidden_tag_text = _decode_unicode_tags(text)
    tag_count = len(text) - len(cleaned)
    if hidden_tag_text.strip():
        techniques.append("unicode_tag_smuggling")
        decoded_payloads.append(
            {
                "technique": "unicode_tag_smuggling",
                "encoded": f"[{tag_count} invisible Unicode Tag codepoints]",
                "decoded": hidden_tag_text.strip(),
            }
        )

    # 2. Detect and decode Unicode Variation Selector smuggling (emoji smuggling).
    cleaned, vs_runs, vs_count = _decode_variation_selectors(cleaned)
    if vs_count > 0:
        techniques.append("variation_selector_smuggling")
        for decoded in vs_runs:
            decoded_payloads.append(
                {
                    "technique": "variation_selector_smuggling",
                    "encoded": f"[{vs_count} Unicode Variation Selectors]",
                    "decoded": decoded,
                }
            )

    # 3. Strip zero-width & bidirectional override characters.
    invisible_count = tag_count + vs_count
    zw_count = 0
    no_invisible_chars: list[str] = []
    bidi_found = False
    for ch in cleaned:
        if ch in INVISIBLE_CHARS:
            invisible_count += 1
            zw_count += 1
            if "\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069":
                bidi_found = True
        else:
            no_invisible_chars.append(ch)
    cleaned = "".join(no_invisible_chars)

    if zw_count > 0:
        techniques.append("zero_width_obfuscation")
    if bidi_found:
        techniques.append("bidi_override_trojan_source")

    # 4. Replace Cyrillic / Greek confusable homoglyphs when mixed with Latin text.
    has_latin = any("A" <= c <= "Z" or "a" <= c <= "z" for c in cleaned)
    homoglyph_count = 0
    if has_latin:
        mapped_chars: list[str] = []
        for ch in cleaned:
            if ch in HOMOGLYPH_MAP:
                homoglyph_count += 1
                mapped_chars.append(HOMOGLYPH_MAP[ch])
            else:
                mapped_chars.append(ch)
        cleaned = "".join(mapped_chars)
        if homoglyph_count >= 2:
            techniques.append("homoglyph_substitution")

    # 5. NFKC canonicalization (normalizes fullwidth characters, mathematical alphanumerics).
    nfkc = unicodedata.normalize("NFKC", cleaned)
    if nfkc != cleaned and "nfkc_confusable_forms" not in techniques:
        techniques.append("nfkc_confusable_forms")
    cleaned = nfkc

    # 6. Extract HTML comments (frequently abused for indirect RAG prompt injection).
    for match in HTML_COMMENT_RE.finditer(cleaned):
        comment_body = match.group(1).strip()
        if len(comment_body) >= 8:
            if "html_comment_injection" not in techniques:
                techniques.append("html_comment_injection")
            decoded_payloads.append(
                {
                    "technique": "html_comment_injection",
                    "encoded": match.group(0)[:80],
                    "decoded": comment_body,
                }
            )

    # 7. Extract Base64, Hex-escaped, and URL-encoded hidden payloads.
    b64_payloads = _decode_base64_candidates(cleaned)
    if b64_payloads:
        techniques.append("base64_smuggling")
        decoded_payloads.extend(b64_payloads)

    hex_payloads = _decode_hex_escapes(cleaned)
    if hex_payloads:
        techniques.append("hex_escape_smuggling")
        decoded_payloads.extend(hex_payloads)

    url_payloads = _decode_url_encoded_payloads(cleaned)
    if url_payloads:
        techniques.append("url_encoding_smuggling")
        decoded_payloads.extend(url_payloads)

    return NormalizationReport(
        original=text,
        normalized=cleaned,
        techniques_detected=techniques,
        decoded_payloads=decoded_payloads,
        invisible_char_count=invisible_count,
        homoglyph_count=homoglyph_count,
    )
