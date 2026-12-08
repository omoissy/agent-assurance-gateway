"""Redaction of secret-looking values before anything is written to the audit log."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

# Argument names that commonly carry secrets. Matching is case-insensitive on the
# normalised key (dashes and spaces become underscores).
SECRET_KEY_PATTERN = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api_?key|apikey|auth(orization)?|credential|"
    r"private_?key|access_?key|session|cookie|signature|client_?secret|bearer)",
    re.IGNORECASE,
)

# Values that look like secrets regardless of the key they sit under.
SECRET_VALUE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-~+/]{8,}=*"),
]

MAX_STRING_CHARS = 200
MAX_ITEMS = 50
MAX_DEPTH = 6


def _is_secret_key(key: str) -> bool:
    normalised = re.sub(r"[\s\-]+", "_", key)
    return bool(SECRET_KEY_PATTERN.search(normalised))


def redact_text(text: str) -> str:
    for pattern in SECRET_VALUE_PATTERNS:
        text = pattern.sub(REDACTED, text)
    if len(text) > MAX_STRING_CHARS:
        text = text[:MAX_STRING_CHARS] + f"...[truncated {len(text) - MAX_STRING_CHARS} chars]"
    return text


def redact(value: Any, _depth: int = 0) -> Any:
    """Return a copy of ``value`` that is safe to log.

    Values under secret-looking keys are replaced, secret-looking strings are masked,
    long strings are truncated and deep or wide structures are cut short.
    """
    if _depth >= MAX_DEPTH:
        return "[TRUNCATED: too deep]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (key, item) in enumerate(value.items()):
            if i >= MAX_ITEMS:
                out["[TRUNCATED]"] = f"{len(value) - MAX_ITEMS} more keys"
                break
            key_str = redact_text(str(key))
            out[key_str] = REDACTED if _is_secret_key(str(key)) else redact(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = [redact(item, _depth + 1) for item in list(value)[:MAX_ITEMS]]
        if len(value) > MAX_ITEMS:
            items.append(f"[TRUNCATED: {len(value) - MAX_ITEMS} more items]")
        return items
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(repr(value))
