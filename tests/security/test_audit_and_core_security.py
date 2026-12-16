from __future__ import annotations

from collections.abc import Generator
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.audit.logger import verify_audit_chain
from app.audit.models import AuditLog
from app.core.crypto import (
    EncryptionError,
    decrypt_at_rest,
    encrypt_at_rest,
    enforce_https_url,
)
from app.core.rate_limit import RateLimiter, get_rate_limiter
from app.core.secrets import SecretConfigurationError, SecretsManager
from app.core.validation import UnsafeInputError, detect_sqli_pattern, reject_unsafe_input, sanitize_text
from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def audit_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide an isolated TestClient with an in-memory SQLite database."""
    get_rate_limiter().reset()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as client:
            yield client, session_factory
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
        get_rate_limiter().reset()


def test_tamper_evident_audit_chain_detects_modification(
    audit_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = audit_client
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "auditchain@acme.test",
            "password": "StrongPass123!",
            "full_name": "Audit Admin",
            "organization_name": "Audit Org",
        },
    )
    assert reg.status_code == 201
    reg_body = reg.json()
    headers = {"Authorization": f"Bearer {reg_body['access_token']}"}
    org_id = uuid.UUID(reg_body["organization"]["id"])

    # Trigger additional audited events
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "auditchain@acme.test", "password": "StrongPass123!"},
    )
    assert login_res.status_code == 200

    # Verify chain via API
    verify_res = client.get("/api/v1/audit/verify", headers=headers)
    assert verify_res.status_code == 200
    assert verify_res.json()["valid"] is True
    assert verify_res.json()["total_records"] >= 2

    # User activity endpoint returns user's own events
    activity_res = client.get("/api/v1/audit/activity", headers=headers)
    assert activity_res.status_code == 200
    assert len(activity_res.json()) >= 2

    # Tamper directly with an audit record in the database
    with session_factory() as db:
        first_log = db.execute(
            select(AuditLog)
            .where(AuditLog.organization_id == org_id)
            .order_by(AuditLog.sequence_number.asc())
        ).scalars().first()
        assert first_log is not None
        first_log.outcome = "tampered"
        db.commit()

        valid, _count, err = verify_audit_chain(db, org_id)
        assert valid is False
        assert err is not None

    verify_after = client.get("/api/v1/audit/verify", headers=headers)
    assert verify_after.status_code == 200
    assert verify_after.json()["valid"] is False


def test_encryption_at_rest_and_tamper_detection() -> None:
    secret_text = "mfa-totp-secret-JBSWY3DPEHPK3PXP"
    encrypted = encrypt_at_rest(secret_text)
    assert encrypted.startswith("v1:")
    assert secret_text not in encrypted
    assert decrypt_at_rest(encrypted) == secret_text

    # Tampering with ciphertext or tag fails MAC verification
    parts = encrypted.split(":")
    tampered = f"{parts[0]}:{parts[1]}:{parts[2]}:AAAA"
    with pytest.raises(EncryptionError):
        decrypt_at_rest(tampered)


def test_secrets_manager_and_transit_https_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = SecretsManager(environment="production")
    monkeypatch.setenv("SECRET_KEY", "changeme-jwt-secret-key-minimum-32-characters-long")
    with pytest.raises(SecretConfigurationError):
        mgr.get_jwt_secret()

    raw_key, key_hash = SecretsManager.generate_api_key()
    assert raw_key.startswith("sx_")
    assert SecretsManager.verify_api_key(raw_key, key_hash) is True
    assert SecretsManager.verify_api_key("sx_wrong", key_hash) is False
    assert SecretsManager.mask_secret("supersecretvalue") == "supe********alue"

    assert enforce_https_url("https://api.sentinelx.local/v1") == "https://api.sentinelx.local/v1"
    with pytest.raises(ValueError):
        enforce_https_url("http://api.sentinelx.local/v1")


def test_input_sanitization_and_sqli_detection() -> None:
    cleaned = sanitize_text("<script>alert(1)</script>Hello\x00World")
    assert "<script>" not in cleaned.lower()
    assert "\x00" not in cleaned

    assert detect_sqli_pattern("admin' OR 1=1 --") is True
    assert detect_sqli_pattern("normal-search-term") is False

    with pytest.raises(UnsafeInputError):
        reject_unsafe_input("test UNION SELECT password FROM users")


def test_rate_limiter_enforces_limit_and_security_headers(
    audit_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    limiter = RateLimiter(redis_url="")
    assert limiter.check("ip:1", limit=2, window_seconds=60).allowed is True
    assert limiter.check("ip:1", limit=2, window_seconds=60).allowed is True
    blocked = limiter.check("ip:1", limit=2, window_seconds=60)
    assert blocked.allowed is False
    assert blocked.remaining == 0

    client, _ = audit_client
    res = client.get("/api/v1/status")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert "X-RateLimit-Limit" in res.headers
