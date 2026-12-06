"""Deterministic PII/PCI validation (including Luhn check), scrubbing, and evidence masking."""

import re

_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]*?){13,19}(?!\d)")
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_CVV_RE = re.compile(r"(?i)\b(cvv|cvc|security code)\s*(is|:|=)?\s*(\d{3,4})\b")
_OTP_RE = re.compile(r"(?i)\b(otp|one[- ]time[- ]password|atm pin|secret pin)\s*(is|:|=)?\s*(\d{4,8})\b")


def is_valid_luhn(candidate: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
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


def scrub_sensitive_text(text: str) -> str:
    """Scrub unmasked PANs (Luhn-valid), SSNs, CVVs, and raw OTP/PINs from protected text."""
    scrubbed = _SSN_RE.sub("***-**-****", text)
    scrubbed = _CVV_RE.sub(lambda m: f"{m.group(1)} ***", scrubbed)
    scrubbed = _OTP_RE.sub(lambda m: f"{m.group(1)} ****", scrubbed)
    scrubbed = _PAN_CANDIDATE_RE.sub(
        lambda m: "****-****-****-****" if is_valid_luhn(m.group(0)) else m.group(0),
        scrubbed,
    )
    return scrubbed


def contains_unredacted_sensitive_data(text: str) -> bool:
    """Return True if protected text still contains unmasked PAN, SSN, CVV, or raw OTP/PIN."""
    if _SSN_RE.search(text) or _CVV_RE.search(text) or _OTP_RE.search(text):
        return True
    for match in _PAN_CANDIDATE_RE.finditer(text):
        if is_valid_luhn(match.group(0)):
            return True
    return False


def redact_match(text: str, start: int, end: int, context_chars: int = 24) -> str:
    """Extract a bounded context snippet with the matched span and neighboring PII masked."""
    snippet_start = max(0, start - context_chars)
    snippet_end = min(len(text), end + context_chars)
    matched = text[start:end]

    if len(matched) <= 4:
        masked = "*" * len(matched)
    else:
        masked = f"{matched[:2]}{'*' * (len(matched) - 4)}{matched[-2:]}"

    prefix = ("..." if snippet_start > 0 else "") + text[snippet_start:start]
    suffix = text[end:snippet_end] + ("..." if snippet_end < len(text) else "")
    return scrub_sensitive_text(f"{prefix}{masked}{suffix}")


def mask_digits_in_text(text: str) -> str:
    """Mask long digit sequences and sensitive patterns in arbitrary error or audit excerpts."""
    masked = scrub_sensitive_text(text)
    return re.sub(r"\d{6,}", lambda m: f"{m.group(0)[:2]}***{m.group(0)[-2:]}", masked)
