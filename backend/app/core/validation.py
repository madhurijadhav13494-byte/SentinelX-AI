from __future__ import annotations

import hmac
import html
from http.cookies import SimpleCookie
import json
import os
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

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


def detect_xss_pattern(value: str) -> bool:
    """Return True if the string contains common XSS vectors."""
    return bool(
        SCRIPT_TAG_RE.search(value)
        or JS_URI_RE.search(value)
        or EVENT_HANDLER_RE.search(value)
    )


def reject_unsafe_input(value: str, *, field_name: str = "input") -> str:
    """Reject strings containing SQL injection signatures and sanitize XSS."""
    if detect_sqli_pattern(value):
        raise UnsafeInputError(f"Potentially unsafe SQL pattern detected in {field_name}")
    if detect_xss_pattern(value):
        raise UnsafeInputError(f"Potentially unsafe XSS pattern detected in {field_name}")
    return sanitize_text(value, escape_html=False)


_SKIP_INSPECTION_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "current_password",
        "new_password",
        "refresh_token",
        "access_token",
        "token",
        "content_base64",
        "raw_log",
        "raw_payload",
        "raw_message",
    }
)


def _contains_unsafe_payload(value: Any, *, key: str | None = None, path: str = "") -> bool:
    if key and key.lower() in _SKIP_INSPECTION_KEYS:
        return False
    if path.startswith("/api/v1/ai/analyze-event") and key == "event_data":
        return False
    if isinstance(value, str):
        return detect_sqli_pattern(value) or detect_xss_pattern(value)
    if isinstance(value, dict):
        return any(
            _contains_unsafe_payload(v, key=str(k), path=path)
            for k, v in value.items()
        )
    if isinstance(value, list):
        return any(_contains_unsafe_payload(item, key=key, path=path) for item in value)
    return False


class InputSecurityMiddleware:
    """ASGI middleware that blocks SQL injection and XSS payloads across API requests."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        query_string = scope.get("query_string", b"").decode("utf-8", errors="ignore")
        if query_string:
            for _k, val in parse_qsl(query_string, keep_blank_values=True):
                if detect_sqli_pattern(val) or detect_xss_pattern(val):
                    response = JSONResponse(
                        status_code=400,
                        content={"detail": "Unsafe input blocked: potential injection or XSS payload detected"},
                    )
                    await response(scope, receive, send)
                    return

        method = scope.get("method", "GET").upper()
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_type = headers.get(b"content-type", b"").decode("latin-1").lower()

        if method in {"POST", "PUT", "PATCH"} and "application/json" in content_type:
            chunks: list[bytes] = []
            more_body = True
            while more_body:
                message = await receive()
                chunks.append(message.get("body", b""))
                more_body = bool(message.get("more_body", False))
            raw_body = b"".join(chunks)

            if raw_body:
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    parsed = None
                if parsed is not None and _contains_unsafe_payload(parsed, path=path):
                    response = JSONResponse(
                        status_code=400,
                        content={"detail": "Unsafe input blocked: potential injection or XSS payload detected"},
                    )
                    await response(scope, receive, send)
                    return

            body_sent = False

            async def _replay_receive() -> Message:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": raw_body, "more_body": False}
                return {"type": "http.disconnect"}

            await self.app(scope, _replay_receive, send)
            return

        await self.app(scope, receive, send)


class CSRFProtectionMiddleware:
    """ASGI middleware enforcing Origin/Referer validation and double-submit CSRF tokens."""

    _MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

    def __init__(self, app: ASGIApp, *, allowed_origins: list[str] | None = None) -> None:
        self.app = app
        self.allowed_origins = {o.rstrip("/") for o in (allowed_origins or []) if o}

    def _is_trusted_origin(self, candidate: str, host_header: str) -> bool:
        normalized = candidate.strip().rstrip("/")
        if normalized in self.allowed_origins:
            return True
        parsed = urlparse(normalized)
        if not parsed.scheme or not parsed.netloc:
            return False
        if host_header and parsed.netloc == host_header:
            return True
        env = os.environ.get("ENVIRONMENT", "development").lower()
        host_name = host_header.split(":")[0] if host_header else ""
        if env != "production" and parsed.hostname in {"localhost", "127.0.0.1"} and host_name in {
            "localhost",
            "127.0.0.1",
            "testserver",
        }:
            return True
        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        if method not in self._MUTATING_METHODS:
            await self.app(scope, receive, send)
            return

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        host_header = headers.get("host", "")
        origin = headers.get("origin")
        referer = headers.get("referer")

        if origin is not None and not self._is_trusted_origin(origin, host_header):
            response = JSONResponse(
                status_code=403,
                content={"detail": "CSRF validation failed: untrusted Origin"},
            )
            await response(scope, receive, send)
            return

        if origin is None and referer is not None:
            parsed_ref = urlparse(referer)
            ref_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}" if parsed_ref.scheme and parsed_ref.netloc else ""
            if not ref_origin or not self._is_trusted_origin(ref_origin, host_header):
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF validation failed: untrusted Referer"},
                )
                await response(scope, receive, send)
                return

        cookie_header = headers.get("cookie")
        auth_header = headers.get("authorization")
        if cookie_header and not auth_header:
            cookie = SimpleCookie()
            cookie.load(cookie_header)
            if "access_token" in cookie or "session_id" in cookie:
                csrf_cookie = cookie.get("csrf_token")
                csrf_header = headers.get("x-csrf-token")
                if not csrf_cookie or not csrf_header or not hmac.compare_digest(
                    csrf_cookie.value, csrf_header
                ):
                    response = JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF validation failed: missing or invalid CSRF token"},
                    )
                    await response(scope, receive, send)
                    return

        await self.app(scope, receive, send)
