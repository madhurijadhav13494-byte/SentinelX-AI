from __future__ import annotations

import base64
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Any
import urllib.parse
import uuid

from app.auth.models import utc_now
from app.core.secrets import get_secrets_manager

PBKDF2_ITERATIONS = 310_000
ACCESS_TOKEN_TTL_SECONDS = 900
REFRESH_TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7
DEFAULT_DEV_SECRET = "changeme-jwt-secret-key-minimum-32-characters-long"


class TokenError(Exception):
    """Raised when a JWT token is malformed, expired, or has an invalid signature."""


def get_secret_key() -> str:
    """Return the signing secret key from SecretsManager/environment."""
    return get_secrets_manager().get_jwt_secret()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        algorithm, iter_str, salt_b64, digest_b64 = password_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
    except Exception:
        return False

    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def _encode_jwt(payload: dict[str, Any]) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = hmac.new(get_secret_key().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"


def decode_token(token: str, expected_type: str | None = None) -> dict[str, Any]:
    """Decode and verify an HS256 JWT token."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("Malformed token")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(get_secret_key().encode("utf-8"), signing_input, hashlib.sha256).digest()

    try:
        actual_sig = _b64url_decode(sig_b64)
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:
        raise TokenError("Invalid token encoding") from exc

    if header.get("alg") != "HS256" or not hmac.compare_digest(actual_sig, expected_sig):
        raise TokenError("Invalid token signature")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() >= exp:
        raise TokenError("Token expired")

    if expected_type is not None and payload.get("type") != expected_type:
        raise TokenError(f"Expected {expected_type} token")

    return payload


def create_access_token(
    *,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    role: str,
    session_id: uuid.UUID,
    email: str,
    ttl_seconds: int = ACCESS_TOKEN_TTL_SECONDS,
) -> str:
    """Create a signed JWT access token."""
    now = int(time.time())
    return _encode_jwt(
        {
            "sub": str(user_id),
            "org_id": str(organization_id),
            "role": role,
            "sid": str(session_id),
            "email": email,
            "type": "access",
            "jti": uuid.uuid4().hex,
            "iat": now,
            "exp": now + ttl_seconds,
        }
    )


def create_refresh_token(
    *,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    jti: str | None = None,
    ttl_seconds: int = REFRESH_TOKEN_TTL_SECONDS,
) -> tuple[str, str, datetime]:
    """Create a signed JWT refresh token and return (token, jti, expires_at)."""
    token_jti = jti or uuid.uuid4().hex
    now_dt = utc_now()
    expires_at = now_dt + timedelta(seconds=ttl_seconds)
    now_ts = int(now_dt.timestamp())
    token = _encode_jwt(
        {
            "sub": str(user_id),
            "org_id": str(organization_id),
            "sid": str(session_id),
            "type": "refresh",
            "jti": token_jti,
            "iat": now_ts,
            "exp": now_ts + ttl_seconds,
        }
    )
    return token, token_jti, expires_at


def generate_mfa_secret() -> str:
    """Generate a base32-encoded TOTP secret."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def get_totp_uri(secret: str, email: str, issuer: str = "SentinelX AI") -> str:
    """Build an otpauth:// provisioning URI for authenticator apps."""
    label = urllib.parse.quote(f"{issuer}:{email}")
    params = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def compute_totp_code(secret: str, for_time: int | None = None, period: int = 30) -> str:
    """Compute a 6-digit RFC 6238 TOTP code."""
    normalized = secret.strip().upper()
    padding = "=" * (-len(normalized) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1, period: int = 30) -> bool:
    """Verify a 6-digit TOTP code within +/- window time steps."""
    cleaned = code.strip()
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    now = int(time.time())
    for step in range(-window, window + 1):
        expected = compute_totp_code(secret, for_time=now + step * period, period=period)
        if hmac.compare_digest(cleaned, expected):
            return True
    return False
