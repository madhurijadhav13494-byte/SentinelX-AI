from __future__ import annotations

import html
import re

CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SCRIPT_TAG_RE = re.compile(r"<\s*/?\s*script[^>]*>", re.IGNORECASE)
EVENT_HANDLER_RE = re.compile(r"\bon\w+\s*=", re.IGNORECASE)
JS_URI_RE = re.compile(r"javascript\s*:", re.IGNORECASE)
SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,126}[a-z0-9]?$")

SQLI_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(\bunion\b\s+\bselect\b)", re.IGNORECASE),
    re.compile(r"(\bor\b\s+1\s*=\s*1\b)", re.IGNORECASE),
    re.compile(r"(--|/\*|\*/|;\s*drop\s+table)", re.IGNORECASE),
    re.compile(r"(\bexec(\s|\+)+(s|x)p\w+)", re.IGNORECASE),
)


class UnsafeInputError(ValueError):
    """Raised when input contains disallowed injection or XSS payloads."""


def sanitize_text(value: str, *, max_length: int = 1000, escape_html: bool = True) -> str:
    """Strip control characters and neutralize script/XSS vectors."""
    cleaned = CONTROL_CHAR_RE.sub("", value).strip()
    cleaned = SCRIPT_TAG_RE.sub("", cleaned)
    cleaned = JS_URI_RE.sub("", cleaned)
    cleaned = EVENT_HANDLER_RE.sub("", cleaned)
    if escape_html:
        cleaned = html.escape(cleaned, quote=True)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def validate_slug(value: str) -> str:
    """Validate a lowercase alphanumeric/hyphen slug identifier."""
    normalized = value.strip().lower()
    if not SAFE_SLUG_RE.match(normalized):
        raise ValueError("Identifier must contain only lowercase letters, digits, and hyphens")
    return normalized


def detect_sqli_pattern(value: str) -> bool:
    """Return True if the string matches common SQL injection signatures."""
    return any(pattern.search(value) for pattern in SQLI_PATTERNS)


def reject_unsafe_input(value: str, *, field_name: str = "input") -> str:
    """Reject strings containing SQL injection signatures and sanitize XSS."""
    if detect_sqli_pattern(value):
        raise UnsafeInputError(f"Potentially unsafe SQL pattern detected in {field_name}")
    return sanitize_text(value, escape_html=False)
