from __future__ import annotations

from collections.abc import Generator
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.models import (
    ALL_ROLES,
    ROLE_AUDITOR,
    ROLE_SECURITY_ADMIN,
    ROLE_SECURITY_ENGINEER,
    ROLE_SOC_ANALYST,
    ROLE_SUPER_ADMIN,
    UserSession,
)
from app.auth.security import compute_totp_code
from app.auth.tenants import CrossTenantAccessError, enforce_tenant_access, scope_query_to_tenant
from app.core.rate_limit import get_rate_limiter
from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def security_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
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


def _register(
    client: TestClient,
    *,
    email: str,
    organization_name: str,
    password: str = "StrongPass123!",
    full_name: str = "Security Tester",
) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": organization_name,
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_authentication_mfa_and_refresh_reuse_detection(
    security_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = security_client
    reg = _register(client, email="mfa-sec@acme.test", organization_name="Acme Sec")
    headers = {"Authorization": f"Bearer {reg['access_token']}"}

    # Enable MFA
    setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    verify = client.post(
        "/api/v1/auth/mfa/verify",
        headers=headers,
        json={"code": compute_totp_code(secret)},
    )
    assert verify.status_code == 200
    assert verify.json()["mfa_enabled"] is True

    # Missing MFA code is rejected
    missing_mfa = client.post(
        "/api/v1/auth/login",
        json={"email": "mfa-sec@acme.test", "password": "StrongPass123!"},
    )
    assert missing_mfa.status_code == 401
    assert missing_mfa.headers.get("X-MFA-Required") == "true"

    # Valid MFA succeeds
    logged_in = client.post(
        "/api/v1/auth/login",
        json={
            "email": "mfa-sec@acme.test",
            "password": "StrongPass123!",
            "mfa_code": compute_totp_code(secret),
        },
    )
    assert logged_in.status_code == 200
    first_refresh = logged_in.json()["refresh_token"]

    # Rotate refresh token
    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert rotated.status_code == 200

    # Reusing the old refresh token revokes the session
    reused = client.post("/api/v1/auth/refresh", json={"refresh_token": first_refresh})
    assert reused.status_code == 401


def test_rbac_role_permissions_enforced(
    security_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = security_client
    admin = _register(client, email="admin@rbac.test", organization_name="RBAC Org")
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    assert admin["role"] == ROLE_SUPER_ADMIN

    roles_res = client.get("/api/v1/auth/roles", headers=admin_headers)
    assert roles_res.status_code == 200
    assert {r["name"] for r in roles_res.json()} == set(ALL_ROLES)

    # Provision SOC Analyst, Security Engineer, Auditor, Security Admin
    for email, role_name in [
        ("analyst@rbac.test", ROLE_SOC_ANALYST),
        ("engineer@rbac.test", ROLE_SECURITY_ENGINEER),
        ("auditor@rbac.test", ROLE_AUDITOR),
        ("secadmin@rbac.test", ROLE_SECURITY_ADMIN),
    ]:
        add_res = client.post(
            "/api/v1/auth/organization/members",
            headers=admin_headers,
            json={
                "email": email,
                "full_name": role_name,
                "password": "StrongPass123!",
                "role": role_name,
            },
        )
        assert add_res.status_code == 201, add_res.text

    # SOC Analyst cannot manage members or read audit logs
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@rbac.test", "password": "StrongPass123!"},
    ).json()
    analyst_headers = {"Authorization": f"Bearer {analyst_login['access_token']}"}
    assert (
        client.post(
            "/api/v1/auth/organization/members",
            headers=analyst_headers,
            json={
                "email": "blocked@rbac.test",
                "full_name": "Blocked",
                "password": "StrongPass123!",
                "role": ROLE_AUDITOR,
            },
        ).status_code
        == 403
    )
    assert client.get("/api/v1/audit/logs", headers=analyst_headers).status_code == 403

    # Auditor can read org overview and audit logs, but cannot add members
    auditor_login = client.post(
        "/api/v1/auth/login",
        json={"email": "auditor@rbac.test", "password": "StrongPass123!"},
    ).json()
    auditor_headers = {"Authorization": f"Bearer {auditor_login['access_token']}"}
    assert client.get("/api/v1/auth/organization", headers=auditor_headers).status_code == 200
    assert client.get("/api/v1/audit/logs", headers=auditor_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/auth/organization/members",
            headers=auditor_headers,
            json={
                "email": "blocked2@rbac.test",
                "full_name": "Blocked2",
                "password": "StrongPass123!",
                "role": ROLE_AUDITOR,
            },
        ).status_code
        == 403
    )


def test_multi_tenant_isolation_denies_cross_tenant_access(
    security_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = security_client
    tenant_a = _register(client, email="alpha@tenanta.test", organization_name="Tenant Alpha")
    tenant_b = _register(client, email="beta@tenantb.test", organization_name="Tenant Beta")

    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}
    org_a_id = tenant_a["organization"]["id"]
    org_b_id = tenant_b["organization"]["id"]

    # Own tenant succeeds
    assert client.get("/api/v1/tenants/current", headers=headers_a).status_code == 200
    assert client.get(f"/api/v1/tenants/{org_a_id}", headers=headers_a).status_code == 200

    # Cross-tenant path access is denied with 403
    cross_get = client.get(f"/api/v1/tenants/{org_b_id}", headers=headers_a)
    assert cross_get.status_code == 403

    # Cross-tenant header spoofing is denied with 403
    spoofed = client.get(
        "/api/v1/tenants/current",
        headers={**headers_a, "X-Organization-ID": org_b_id},
    )
    assert spoofed.status_code == 403

    # Cross-tenant session revocation is denied
    b_session_id = tenant_b["session_id"]
    assert client.delete(f"/api/v1/auth/sessions/{b_session_id}", headers=headers_a).status_code in {403, 404}

    # Own tenant update writes tamper-evident audit log
    patch_res = client.patch(
        "/api/v1/tenants/current",
        headers=headers_a,
        json={"name": "Tenant Alpha Updated"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["name"] == "Tenant Alpha Updated"
    verify_a = client.get("/api/v1/audit/verify", headers=headers_a)
    assert verify_a.status_code == 200
    assert verify_a.json()["valid"] is True

    # Tenant A's audit logs do not contain Tenant B's events
    logs_a = client.get("/api/v1/audit/logs", headers=headers_a).json()
    assert any(entry["action"] == "org.updated" for entry in logs_a)
    logs_b = client.get("/api/v1/audit/logs", headers=headers_b).json()
    assert all(entry["organization_id"] == org_a_id for entry in logs_a)
    assert all(entry["organization_id"] == org_b_id for entry in logs_b)

    # Direct helper checks
    with pytest.raises(CrossTenantAccessError):
        enforce_tenant_access(uuid.UUID(org_b_id), uuid.UUID(org_a_id), resource_type="incident")

    with session_factory() as db:
        scoped_sessions = db.execute(
            scope_query_to_tenant(select(UserSession), UserSession, uuid.UUID(org_a_id))
        ).scalars().all()
        assert len(scoped_sessions) >= 1
        assert all(str(s.organization_id) == org_a_id for s in scoped_sessions)
