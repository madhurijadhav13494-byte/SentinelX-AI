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
    OrganizationMember,
    UserSession,
    enforce_tenant_access,
    scope_query_to_tenant,
)
from app.auth.security import compute_totp_code
from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def auth_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide a TestClient backed by an isolated in-memory SQLite database."""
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


def _register_user(
    client: TestClient,
    *,
    email: str,
    password: str = "StrongPass123!",
    full_name: str = "Alice Analyst",
    organization_name: str = "Acme SecOps",
    device_name: str = "MacBook Pro",
) -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "organization_name": organization_name,
            "device_name": device_name,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_register_and_duplicate_conflict(auth_client: tuple[TestClient, sessionmaker[Session]]) -> None:
    client, _ = auth_client
    first = _register_user(client, email="admin@acme.test", organization_name="Acme Corp")
    assert first["token_type"] == "bearer"
    assert first["access_token"]
    assert first["refresh_token"]
    assert first["role"] == ROLE_SUPER_ADMIN
    assert first["organization"]["name"] == "Acme Corp"

    second = _register_user(client, email="second@beta.test", organization_name="Beta Corp")
    assert second["role"] == ROLE_SECURITY_ADMIN

    dup = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@acme.test",
            "password": "StrongPass123!",
            "full_name": "Duplicate",
        },
    )
    assert dup.status_code == 409


def test_login_mfa_and_session_device_management(
    auth_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = auth_client
    reg = _register_user(client, email="mfa@acme.test", device_name="Primary Laptop")
    access_token = reg["access_token"]
    headers = {"Authorization": f"Bearer {access_token}"}

    # Setup and enable MFA
    setup_res = client.post("/api/v1/auth/mfa/setup", headers=headers)
    assert setup_res.status_code == 200
    secret = setup_res.json()["secret"]
    assert "otpauth://totp/" in setup_res.json()["otpauth_uri"]

    totp_code = compute_totp_code(secret)
    verify_res = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": totp_code})
    assert verify_res.status_code == 200
    assert verify_res.json()["mfa_enabled"] is True

    # Login without MFA code must be rejected with X-MFA-Required
    no_mfa_res = client.post(
        "/api/v1/auth/login",
        json={"email": "mfa@acme.test", "password": "StrongPass123!"},
    )
    assert no_mfa_res.status_code == 401
    assert no_mfa_res.headers.get("X-MFA-Required") == "true"

    # Login with valid MFA code succeeds and creates a second device session
    login_res = client.post(
        "/api/v1/auth/login",
        json={
            "email": "mfa@acme.test",
            "password": "StrongPass123!",
            "mfa_code": compute_totp_code(secret),
            "device_name": "SOC Workstation",
            "device_id": "dev-soc-01",
        },
    )
    assert login_res.status_code == 200
    login_body = login_res.json()
    second_headers = {"Authorization": f"Bearer {login_body['access_token']}"}

    # Activity tracking via /me
    me_res = client.get("/api/v1/auth/me", headers=second_headers)
    assert me_res.status_code == 200
    me_body = me_res.json()
    assert me_body["last_login_at"] is not None
    assert me_body["last_active_at"] is not None

    # List sessions and revoke the first session
    sessions_res = client.get("/api/v1/auth/sessions", headers=second_headers)
    assert sessions_res.status_code == 200
    sessions = sessions_res.json()
    assert len(sessions) == 2
    assert any(s["device_name"] == "SOC Workstation" and s["is_current"] for s in sessions)

    first_session_id = reg["session_id"]
    del_res = client.delete(f"/api/v1/auth/sessions/{first_session_id}", headers=second_headers)
    assert del_res.status_code == 204

    # Revoked first session token is now rejected
    revoked_me = client.get("/api/v1/auth/me", headers=headers)
    assert revoked_me.status_code == 401


def test_refresh_token_rotation_and_replay_protection(
    auth_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = auth_client
    reg = _register_user(client, email="refresh@acme.test")
    old_refresh = reg["refresh_token"]

    refresh_res = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert refresh_res.status_code == 200
    rotated = refresh_res.json()
    assert rotated["access_token"] != reg["access_token"]
    assert rotated["refresh_token"] != old_refresh

    # Using the rotated new access token works
    me_res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {rotated['access_token']}"},
    )
    assert me_res.status_code == 200

    # Replaying the old refresh token fails and revokes the session
    replay_res = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert replay_res.status_code == 401

    after_replay_res = client.post("/api/v1/auth/refresh", json={"refresh_token": rotated["refresh_token"]})
    assert after_replay_res.status_code == 401


def test_rbac_five_roles_and_tenant_isolation(
    auth_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = auth_client
    org_a = _register_user(client, email="super@orga.test", organization_name="Org Alpha")
    org_b = _register_user(client, email="admin@orgb.test", organization_name="Org Beta")

    headers_a = {"Authorization": f"Bearer {org_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {org_b['access_token']}"}

    # Verify all 5 canonical roles are exposed
    roles_res = client.get("/api/v1/auth/roles", headers=headers_a)
    assert roles_res.status_code == 200
    role_names = [r["name"] for r in roles_res.json()]
    assert role_names == list(ALL_ROLES)

    # Admin in Org A provisions SOC Analyst, Security Engineer, and Auditor
    for email, role_name in [
        ("analyst@orga.test", ROLE_SOC_ANALYST),
        ("engineer@orga.test", ROLE_SECURITY_ENGINEER),
        ("auditor@orga.test", ROLE_AUDITOR),
    ]:
        add_res = client.post(
            "/api/v1/auth/organization/members",
            headers=headers_a,
            json={
                "email": email,
                "full_name": role_name,
                "password": "UserPass123!",
                "role": role_name,
            },
        )
        assert add_res.status_code == 201, add_res.text
        assert add_res.json()["role"] == role_name

    # Auditor can read organization overview but cannot add members
    auditor_login = client.post(
        "/api/v1/auth/login",
        json={"email": "auditor@orga.test", "password": "UserPass123!"},
    ).json()
    auditor_headers = {"Authorization": f"Bearer {auditor_login['access_token']}"}
    assert client.get("/api/v1/auth/organization", headers=auditor_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/auth/organization/members",
            headers=auditor_headers,
            json={
                "email": "blocked@orga.test",
                "full_name": "Blocked",
                "password": "UserPass123!",
                "role": ROLE_SOC_ANALYST,
            },
        ).status_code
        == 403
    )

    # SOC Analyst does not have org:read permission
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@orga.test", "password": "UserPass123!"},
    ).json()
    analyst_headers = {"Authorization": f"Bearer {analyst_login['access_token']}"}
    assert client.get("/api/v1/auth/organization", headers=analyst_headers).status_code == 403

    # Tenant isolation: Org B cannot see Org A's members or revoke Org A's sessions
    org_b_overview = client.get("/api/v1/auth/organization", headers=headers_b).json()
    org_b_emails = {m["email"] for m in org_b_overview["members"]}
    assert org_b_emails == {"admin@orgb.test"}

    revoke_cross_tenant = client.delete(
        f"/api/v1/auth/sessions/{org_a['session_id']}",
        headers=headers_b,
    )
    assert revoke_cross_tenant.status_code == 404

    # Direct model-level tenant isolation helpers
    org_a_id = uuid.UUID(org_a["organization"]["id"])
    org_b_id = uuid.UUID(org_b["organization"]["id"])
    with pytest.raises(PermissionError):
        enforce_tenant_access(org_a_id, org_b_id)

    with session_factory() as db:
        scoped_members = db.execute(
            scope_query_to_tenant(select(OrganizationMember), OrganizationMember, org_b_id)
        ).scalars().all()
        assert len(scoped_members) == 1
        scoped_sessions = db.execute(
            scope_query_to_tenant(select(UserSession), UserSession, org_b_id)
        ).scalars().all()
        assert len(scoped_sessions) == 1


def test_refresh_token_with_double_hyphen_not_blocked_by_input_middleware(
    auth_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = auth_client
    res = client.post("/api/v1/auth/refresh", json={"refresh_token": "eyJ--fake.jwt--token.sig--nature"})
    assert res.status_code == 401
