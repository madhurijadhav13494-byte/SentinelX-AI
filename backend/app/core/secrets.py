from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets as py_secrets

DEFAULT_DEV_SECRET = "changeme-jwt-secret-key-minimum-32-characters-long"
DEFAULT_DEV_ENCRYPTION_KEY = "changeme-encryption-key-minimum-32-chars"


class SecretConfigurationError(RuntimeError):
    """Raised when a required secret is missing or insecure in production."""


class SecretsManager:
    """Centralized secrets and API credential management."""

    def __init__(self, environment: str | None = None) -> None:
        self.environment = (environment or os.environ.get("ENVIRONMENT", "development")).lower()

    def get_secret(self, name: str, *, default: str | None = None, min_length: int = 16) -> str:
        """Retrieve a secret from environment variables, enforcing strength in production."""
        value = os.environ.get(name) or default
        if not value:
            raise SecretConfigurationError(f"Secret '{name}' is not configured")
        if self.environment == "production" and (
            len(value) < min_length or value.startswith("changeme-")
        ):
            raise SecretConfigurationError(
                f"Secret '{name}' does not meet production security requirements"
            )
        return value

    def get_jwt_secret(self) -> str:
        """Return the JWT signing secret."""
        return self.get_secret("SECRET_KEY", default=DEFAULT_DEV_SECRET, min_length=32)

    def get_encryption_key(self) -> bytes:
        """Derive a 32-byte encryption key from ENCRYPTION_KEY or SECRET_KEY."""
        raw = (
            os.environ.get("ENCRYPTION_KEY")
            or os.environ.get("SECRET_KEY")
            or DEFAULT_DEV_ENCRYPTION_KEY
        )
        if self.environment == "production" and raw.startswith("changeme-"):
            raise SecretConfigurationError("ENCRYPTION_KEY must be set in production")
        return hashlib.sha256(raw.encode("utf-8")).digest()

    @staticmethod
    def mask_secret(value: str, visible_chars: int = 4) -> str:
        """Mask a secret value for safe logging or display."""
        if not value:
            return ""
        if len(value) <= visible_chars * 2:
            return "*" * len(value)
        return f"{value[:visible_chars]}{'*' * (len(value) - visible_chars * 2)}{value[-visible_chars:]}"

    @staticmethod
    def generate_api_key(prefix: str = "sx") -> tuple[str, str]:
        """Generate a new API key and its SHA-256 hash: returns (raw_key, key_hash)."""
        token = base64.urlsafe_b64encode(py_secrets.token_bytes(24)).rstrip(b"=").decode("ascii")
        raw_key = f"{prefix}_{token}"
        key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        return raw_key, key_hash

    @staticmethod
    def verify_api_key(raw_key: str, expected_hash: str) -> bool:
        """Verify an API key against its stored SHA-256 hex digest in constant time."""
        actual_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
        return hmac.compare_digest(actual_hash, expected_hash)


_default_manager = SecretsManager()


def get_secrets_manager() -> SecretsManager:
    """Return the default SecretsManager instance."""
    return _default_manager
