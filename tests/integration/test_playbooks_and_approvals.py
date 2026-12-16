from __future__ import annotations

from collections.abc import Generator
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.assets.models import Asset
from app.auth.models import seed_default_roles_and_permissions
from app.database import Base, get_db
from app.incidents.models import IncidentAssignment, IncidentComment
from app.main import app
from app.notifications.models import Notification
from app.response.models import ApprovalRequest, ResponseExecution


@pytest.fixture()
def isolated_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide a TestClient backed by an isolated in-memory SQLite database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    with session_factory() as db:
        seed_default_roles_and_permissions(db)
        db.commit()

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client, session_factory
    app.dependency_overrides.clear()
    engine.dispose()


def _register(client: TestClient, email: str, org_name: str) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "Playbook Security Admin",
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_playbook_execution_with_approval_gate_and_asset_isolation(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Verify FR-016 and FR-026: playbook steps run, high-impact isolation blocks until approved, then executes."""
    client, session_factory = isolated_client
    auth = _register(client, "admin-pb@sentinelx.test", "Playbook Org A")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    asset_res = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "hostname": "prod-db-01.internal",
            "ip_address": "10.0.1.50",
            "asset_type": "server",
            "environment": "production",
            "criticality": "critical",
        },
    )
    assert asset_res.status_code == 201, asset_res.text
    asset_id = asset_res.json()["id"]

    inc_res = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Suspicious lateral movement on prod-db-01",
            "severity": "critical",
            "priority": "p1",
        },
    )
    assert inc_res.status_code == 201, inc_res.text
    incident_id = inc_res.json()["id"]

    pb_res = client.post(
        "/api/v1/response/playbooks",
        headers=headers,
        json={
            "name": "Critical Containment Playbook",
            "description": "Assign, notify, recommend, integrate with EDR, and gate isolation",
            "trigger_type": "manual",
            "requires_approval": True,
            "steps": [
                {"name": "Assign Triage", "type": "assign_investigation", "task": "Investigate prod-db-01"},
                {"name": "Notify SOC", "type": "notify_team", "channel": "slack", "severity": "critical"},
                {"name": "Remediation Advice", "type": "recommend_remediation"},
                {
                    "name": "EDR Snapshot",
                    "type": "tool_integration",
                    "tool": "edr_crowdstrike",
                    "action": "collect_triage",
                },
                {
                    "name": "Isolate Production Asset",
                    "type": "isolate_asset",
                    "asset_id": asset_id,
                    "action_summary": "Isolate prod-db-01.internal on EDR",
                },
            ],
        },
    )
    assert pb_res.status_code == 201, pb_res.text
    playbook_id = pb_res.json()["id"]

    trig_res = client.post(
        f"/api/v1/response/playbooks/{playbook_id}/trigger",
        headers=headers,
        json={"incident_id": incident_id},
    )
    assert trig_res.status_code == 200, trig_res.text
    exec_data = trig_res.json()
    assert exec_data["status"] == "awaiting_approval", exec_data["execution_log"]
    assert len(exec_data["execution_log"]) == 5
    assert [step["status"] for step in exec_data["execution_log"][:4]] == [
        "completed",
        "completed",
        "completed",
        "completed",
    ]
    assert exec_data["execution_log"][4]["status"] == "awaiting_approval"
    assert len(exec_data["approvals"]) == 1
    approval_id = exec_data["approvals"][0]["id"]

    # Asset MUST still be active prior to human approval
    with session_factory() as db:
        asset = db.execute(select(Asset).where(Asset.id == uuid.UUID(asset_id))).scalar_one()
        assert asset.status == "active"
        assignments = db.execute(select(IncidentAssignment)).scalars().all()
        assert len(assignments) == 1
        notifications = db.execute(select(Notification)).scalars().all()
        assert len(notifications) == 1
        assert notifications[0].channel == "slack"
        comments = db.execute(select(IncidentComment)).scalars().all()
        assert len(comments) >= 2

    # Approve the high-impact action
    dec_res = client.post(
        f"/api/v1/response/approvals/{approval_id}/decide",
        headers=headers,
        json={"decision": "approved", "decision_notes": "Confirmed ransomware containment"},
    )
    assert dec_res.status_code == 200, dec_res.text
    assert dec_res.json()["status"] == "approved"

    # Execution should now be completed and asset isolated
    ex_detail = client.get(f"/api/v1/response/executions/{exec_data['id']}", headers=headers)
    assert ex_detail.status_code == 200
    assert ex_detail.json()["status"] == "completed"

    with session_factory() as db:
        asset = db.execute(select(Asset).where(Asset.id == uuid.UUID(asset_id))).scalar_one()
        assert asset.status == "isolated"


def test_playbook_step_failure_preserves_prior_execution_history(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Verify FR-026: when a playbook step fails, every response action taken so far is still recorded."""
    client, session_factory = isolated_client
    auth = _register(client, "admin-fail@sentinelx.test", "Playbook Org Fail")
    headers = {"Authorization": f"Bearer {auth['access_token']}"}

    pb_res = client.post(
        "/api/v1/response/playbooks",
        headers=headers,
        json={
            "name": "Partial Failure Playbook",
            "requires_approval": True,
            "steps": [
                {"name": "Notify On-Call", "type": "notify_team", "channel": "pagerduty", "severity": "high"},
                {"name": "Unapproved Tool Step", "type": "tool_integration", "tool": "unapproved_shell"},
                {"name": "Never Reached", "type": "recommend_remediation"},
            ],
        },
    )
    assert pb_res.status_code == 201, pb_res.text
    playbook_id = pb_res.json()["id"]

    trig_res = client.post(f"/api/v1/response/playbooks/{playbook_id}/trigger", headers=headers, json={})
    assert trig_res.status_code == 200, trig_res.text
    data = trig_res.json()
    assert data["status"] == "failed"
    assert len(data["execution_log"]) == 2
    assert data["execution_log"][0]["status"] == "completed"
    assert data["execution_log"][0]["step_name"] == "Notify On-Call"
    assert data["execution_log"][1]["status"] == "failed"
    assert "not in the approved integrations list" in data["execution_log"][1]["error"]

    with session_factory() as db:
        stored_exec = db.execute(
            select(ResponseExecution).where(ResponseExecution.id == uuid.UUID(data["id"]))
        ).scalar_one()
        assert stored_exec.status == "failed"
        assert len(stored_exec.execution_log) == 2
        notifications = db.execute(select(Notification)).scalars().all()
        assert len(notifications) == 1


def test_approval_rejection_blocks_execution_and_enforces_tenant_isolation(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Verify rejected approvals do not execute and other tenants cannot access or decide approvals."""
    client, session_factory = isolated_client
    auth_a = _register(client, "tenant-a-pb@sentinelx.test", "Tenant A PB")
    auth_b = _register(client, "tenant-b-pb@sentinelx.test", "Tenant B PB")
    headers_a = {"Authorization": f"Bearer {auth_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {auth_b['access_token']}"}

    # AI recommend-response creates a pending approval request for high-impact isolation
    ai_res = client.post(
        "/api/v1/ai/recommend-response",
        headers=headers_a,
        json={
            "question": "Contain compromised host",
            "proposed_actions": ["Isolate production asset prod-api-02"],
            "create_approvals": True,
        },
    )
    assert ai_res.status_code == 200, ai_res.text
    approvals = ai_res.json()["approval_requests"]
    assert len(approvals) >= 1
    approval_id = approvals[0]["id"]

    # Tenant B cannot decide Tenant A's approval
    cross_res = client.post(
        f"/api/v1/response/approvals/{approval_id}/decide",
        headers=headers_b,
        json={"decision": "approved"},
    )
    assert cross_res.status_code == 403

    # Tenant A rejects the approval
    rej_res = client.post(
        f"/api/v1/response/approvals/{approval_id}/decide",
        headers=headers_a,
        json={"decision": "rejected", "decision_notes": "False positive alert"},
    )
    assert rej_res.status_code == 200
    assert rej_res.json()["status"] == "rejected"

    with session_factory() as db:
        req = db.execute(select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(approval_id))).scalar_one()
        assert req.status == "rejected"

    # Analytics report generation also succeeds alongside notifications and approvals (T069)
    rep_res = client.post(
        "/api/v1/ai/generate-report",
        headers=headers_a,
        json={"report_type": "incident", "format": "json"},
    )
    assert rep_res.status_code == 200, rep_res.text
    assert rep_res.json()["report_id"]
