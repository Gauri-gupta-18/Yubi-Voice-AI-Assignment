"""Adversarial text hygiene: Unicode NFKC, zero-width/bidi stripping, and control-char cleanup."""

import hashlib
import re
import unicodedata

# Zero-width, soft-hyphen, and bidirectional override codepoints commonly used to bypass regexes
_OBFUSCATION_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SPACE_RE = re.compile(r"[ \t]+")


def sanitize_text(raw_text: str) -> tuple[str, str, bool]:
    """Sanitize untrusted transcript text deterministically.

    Returns:
        `(normalized_text, raw_text_sha256, was_obfuscated)`
    """
    raw_hash = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()

    had_hidden_chars = bool(_OBFUSCATION_CHARS_RE.search(raw_text) or _CONTROL_CHARS_RE.search(raw_text))
    cleaned = _OBFUSCATION_CHARS_RE.sub("", raw_text)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)

    nfkc = unicodedata.normalize("NFKC", cleaned)
    # Flag obfuscation if hidden formatting chars were present or NFKC collapsed non-ASCII compatibility chars
    had_compatibility_folding = nfkc != cleaned and not cleaned.isascii()

    normalized = _MULTI_SPACE_RE.sub(" ", nfkc).strip()
    was_obfuscated = had_hidden_chars or had_compatibility_folding
    return normalized, raw_hash, was_obfuscated

