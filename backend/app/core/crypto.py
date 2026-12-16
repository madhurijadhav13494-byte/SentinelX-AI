from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlparse

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from app.core.secrets import get_secrets_manager

ENVELOPE_VERSION = "v1"
BYTES_ENVELOPE_PREFIX = b"SXENC1:"


class EncryptionError(ValueError):
    """Raised when decryption or authentication tag verification fails."""


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic SHA-256 CTR keystream for symmetric encryption."""
    blocks: list[bytes] = []
    counter = 0
    generated = 0
    while generated < length:
        block_input = nonce + counter.to_bytes(8, "big")
        block = hmac.new(enc_key, block_input, hashlib.sha256).digest()
        blocks.append(block)
        generated += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive independent encryption and MAC subkeys from a 32-byte master key."""
    enc_key = hmac.new(master_key, b"sentinelx-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"sentinelx-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt_at_rest(plaintext: str, key: bytes | None = None) -> str:
    """Encrypt a UTF-8 string using Encrypt-then-MAC (SHA-256 CTR + HMAC-SHA256)."""
    master_key = key or get_secrets_manager().get_encryption_key()
    enc_key, mac_key = _derive_subkeys(master_key)
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream, strict=True))
    tag = hmac.new(mac_key, ENVELOPE_VERSION.encode("ascii") + nonce + ciphertext, hashlib.sha256).digest()
    return (
        f"{ENVELOPE_VERSION}:"
        f"{base64.urlsafe_b64encode(nonce).decode('ascii')}:"
        f"{base64.urlsafe_b64encode(ciphertext).decode('ascii')}:"
        f"{base64.urlsafe_b64encode(tag).decode('ascii')}"
    )


def decrypt_at_rest(token: str, key: bytes | None = None) -> str:
    """Verify MAC and decrypt an Encrypt-then-MAC token produced by encrypt_at_rest."""
    parts = token.split(":")
    if len(parts) != 4 or parts[0] != ENVELOPE_VERSION:
        raise EncryptionError("Invalid encrypted payload format")

    master_key = key or get_secrets_manager().get_encryption_key()
    enc_key, mac_key = _derive_subkeys(master_key)

    try:
        nonce = base64.urlsafe_b64decode(parts[1])
        ciphertext = base64.urlsafe_b64decode(parts[2])
        actual_tag = base64.urlsafe_b64decode(parts[3])
    except Exception as exc:
        raise EncryptionError("Malformed base64 encrypted payload") from exc

    expected_tag = hmac.new(
        mac_key,
        ENVELOPE_VERSION.encode("ascii") + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise EncryptionError("Encrypted payload authentication failed")

    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))
    try:
        return plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EncryptionError("Decrypted payload is not valid UTF-8") from exc


def encrypt_bytes_at_rest(data: bytes, key: bytes | None = None) -> bytes:
    """Encrypt raw bytes using Encrypt-then-MAC (SHA-256 CTR + HMAC-SHA256)."""
    master_key = key or get_secrets_manager().get_encryption_key()
    enc_key, mac_key = _derive_subkeys(master_key)
    nonce = secrets.token_bytes(16)
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream, strict=True))
    tag = hmac.new(mac_key, BYTES_ENVELOPE_PREFIX + nonce + ciphertext, hashlib.sha256).digest()
    return BYTES_ENVELOPE_PREFIX + nonce + tag + ciphertext


def decrypt_bytes_at_rest(payload: bytes, key: bytes | None = None) -> bytes:
    """Verify MAC and decrypt bytes encrypted with encrypt_bytes_at_rest."""
    header_len = len(BYTES_ENVELOPE_PREFIX) + 16 + 32
    if not payload.startswith(BYTES_ENVELOPE_PREFIX) or len(payload) < header_len:
        raise EncryptionError("Invalid encrypted binary payload format")

    master_key = key or get_secrets_manager().get_encryption_key()
    enc_key, mac_key = _derive_subkeys(master_key)
    offset = len(BYTES_ENVELOPE_PREFIX)
    nonce = payload[offset : offset + 16]
    actual_tag = payload[offset + 16 : offset + 48]
    ciphertext = payload[offset + 48 :]

    expected_tag = hmac.new(
        mac_key,
        BYTES_ENVELOPE_PREFIX + nonce + ciphertext,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        raise EncryptionError("Encrypted binary payload authentication failed")

    stream = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))


def enforce_https_url(url: str, *, allow_localhost: bool = True) -> str:
    """Ensure external URLs use HTTPS in transit (optionally allowing localhost in dev)."""
    parsed = urlparse(url.strip())
    if parsed.scheme == "https":
        return url.strip()
    if allow_localhost and parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
        return url.strip()
    raise ValueError(f"Insecure transport scheme '{parsed.scheme}'; HTTPS is required")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach transport and browser security headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-XSS-Protection", "1; mode=block")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        )
        if request.url.path.startswith("/api/v1/auth"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
