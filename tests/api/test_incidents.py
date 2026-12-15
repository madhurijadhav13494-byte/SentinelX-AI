from __future__ import annotations

import base64
from collections.abc import Generator
import hashlib
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def isolated_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide a TestClient backed by an isolated in-memory SQLite database."""
    monkeypatch.setenv("SENTINELX_EVIDENCE_DIR", str(tmp_path / "evidence"))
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
    with TestClient(app) as client:
        yield client, session_factory
    app.dependency_overrides.clear()
    engine.dispose()


def _register_org(client: TestClient, email: str, org_name: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "SOC Lead",
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    return {
        "access_token": data["access_token"],
        "organization_id": data["organization"]["id"],
        "user_id": data["user"]["id"],
    }


def test_manual_incident_lifecycle_notes_evidence_rca_and_audit(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register_org(client, "inc-a@sentinelx.test", "Incident Org A")
    tenant_b = _register_org(client, "inc-b@sentinelx.test", "Incident Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # Ingest a security event to link to the incident
    ingest_resp = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "event_type": "suspicious_process",
            "severity": "high",
            "source": "edr-agent",
            "source_ip": "203.0.113.55",
            "actor": "svc-deploy",
            "hostname": "prod-app-01",
        },
    )
    assert ingest_resp.status_code == 202
    event_id = ingest_resp.json()["results"][0]["id"]

    # Create incident manually with event linkage
    create_resp = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={
            "title": "Suspicious process execution on prod-app-01",
            "description": "Encoded PowerShell child process observed",
            "severity": "high",
            "event_ids": [event_id],
        },
    )
    assert create_resp.status_code == 201
    incident = create_resp.json()
    incident_id = incident["id"]
    assert incident["priority"] == "p2"
    assert incident["status"] == "open"
    assert incident["linked_event_count"] == 1
    assert incident["active_assignee"]["assignee_id"] == tenant_a["user_id"]

    # Cross-tenant isolation -> 403
    assert client.get(f"/api/v1/incidents/{incident_id}", headers=headers_b).status_code == 403

    # List incidents with filter
    list_resp = client.get("/api/v1/incidents?severity=high", headers=headers_a)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    # Add investigation note
    note_resp = client.post(
        f"/api/v1/incidents/{incident_id}/notes",
        headers=headers_a,
        json={"body": "Verified parent process PID 4412 spawned from sshd.", "is_internal": True},
    )
    assert note_resp.status_code == 201

    # Reject disallowed executable evidence file extension
    bad_ev = client.post(
        f"/api/v1/incidents/{incident_id}/evidence",
        headers=headers_a,
        json={
            "title": "Malicious payload",
            "evidence_type": "artifact",
            "filename": "../../evil.exe",
            "content_base64": base64.b64encode(b"MZ").decode("ascii"),
        },
    )
    assert bad_ev.status_code == 400

    # Attach valid evidence file and verify download & SHA-256
    raw_log = b"2026-12-15T10:00:00Z sshd accepted publickey for svc-deploy from 203.0.113.55\n"
    expected_sha = hashlib.sha256(raw_log).hexdigest()
    ev_resp = client.post(
        f"/api/v1/incidents/{incident_id}/evidence",
        headers=headers_a,
        json={
            "title": "Auth log snippet",
            "evidence_type": "log_extract",
            "filename": "auth_snippet.log",
            "content_type": "text/plain",
            "content_base64": base64.b64encode(raw_log).decode("ascii"),
        },
    )
    assert ev_resp.status_code == 201
    ev_data = ev_resp.json()
    assert ev_data["sha256_hash"] == expected_sha

    dl_resp = client.get(
        f"/api/v1/incidents/{incident_id}/evidence/{ev_data['id']}/download",
        headers=headers_a,
    )
    assert dl_resp.status_code == 200
    assert dl_resp.content == raw_log

    # Lifecycle status transitions
    t1 = client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        headers=headers_a,
        json={"status": "investigating", "reason": "Analyst triage started"},
    )
    assert t1.status_code == 200
    assert t1.json()["status"] == "investigating"

    # Same-status transition -> 400
    dup_t = client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        headers=headers_a,
        json={"status": "investigating"},
    )
    assert dup_t.status_code == 400

    # Upsert Root-Cause Analysis
    rca_resp = client.put(
        f"/api/v1/incidents/{incident_id}/rca",
        headers=headers_a,
        json={
            "root_cause_category": "credential_compromise",
            "summary": "Leaked deploy SSH key used from external IP.",
            "remediation_steps": "Revoked SSH key and rotated service credentials.",
        },
    )
    assert rca_resp.status_code == 200
    assert rca_resp.json()["root_cause_category"] == "credential_compromise"

    # Resolve and close incident
    t2 = client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        headers=headers_a,
        json={"status": "resolved", "reason": "Credentials rotated"},
    )
    assert t2.status_code == 200
    assert t2.json()["resolved_at"] is not None

    t3 = client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        headers=headers_a,
        json={"status": "closed", "reason": "Post-incident review complete"},
    )
    assert t3.status_code == 200
    assert t3.json()["closed_at"] is not None

    # Verify detail view has timeline, evidence, notes, RCA, history, and audit records
    detail_resp = client.get(f"/api/v1/incidents/{incident_id}", headers=headers_a)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["notes"]) == 1
    assert len(detail["evidence"]) == 1
    assert detail["root_cause"]["summary"] == "Leaked deploy SSH key used from external IP."
    assert len(detail["history"]) >= 6
    assert len(detail["timeline"]) >= 7
    assert any(a["action"] == "incident.status_updated" for a in detail["audit_logs"])

    # Verify tamper-evident audit chain remains valid
    verify_resp = client.get("/api/v1/audit/verify", headers=headers_a)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_automatic_incident_creation_from_correlated_alerts(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant = _register_org(client, "corr@sentinelx.test", "Correlation Org")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    # Create a brute-force detection rule with threshold 2
    rule_resp = client.post(
        "/api/v1/detection-rules",
        headers=headers,
        json={
            "name": "SSH Brute Force Corr Rule",
            "technique": "brute_force",
            "severity": "critical",
            "is_enabled": True,
            "condition_json": {
                "event_types": ["failed_login"],
                "threshold_count": 2,
                "window_seconds": 300,
                "group_by": "source_ip",
            },
        },
    )
    assert rule_resp.status_code == 201

    # Ingest 2 correlated failed_login events + 1 suspicious_process from same source IP
    for idx in range(3):
        ev_type = "failed_login" if idx < 2 else "suspicious_process"
        resp = client.post(
            "/api/v1/events/ingest",
            headers=headers,
            json={
                "event_type": ev_type,
                "severity": "high",
                "source": "auth-gateway",
                "source_ip": "198.51.100.77",
                "actor": "admin",
                "external_event_id": f"corr-ev-{idx}",
            },
        )
        assert resp.status_code == 202

    # Automatic correlation should have created a prioritized, assigned incident linked to source events
    inc_resp = client.get("/api/v1/incidents", headers=headers)
    assert inc_resp.status_code == 200
    incidents = inc_resp.json()
    assert len(incidents) >= 1
    auto_inc = incidents[0]
    assert auto_inc["source"] == "correlated_alerts"
    assert auto_inc["priority"] in ("p1", "p2")
    assert auto_inc["linked_event_count"] >= 1
    assert auto_inc["active_assignee"] is not None
