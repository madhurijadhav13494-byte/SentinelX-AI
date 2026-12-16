from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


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


def _register_org(client: TestClient, email: str, org: str) -> tuple[str, str]:
    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "SOC Lead",
            "organization_name": org,
        },
    )
    assert res.status_code == 201
    data = res.json()
    return data["access_token"], data["user"]["id"]


def test_analytics_dashboard_trends_and_incident_metrics(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    token_a, user_a_id = _register_org(client, "analytics-a@sentinelx.test", "Analytics Org A")
    token_b, _ = _register_org(client, "analytics-b@sentinelx.test", "Analytics Org B")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    # Create asset, ingest event, create critical incident, resolve another incident
    asset_res = client.post(
        "/api/v1/assets",
        headers=headers_a,
        json={"hostname": "risk-db-01", "asset_type": "database", "criticality": "critical"},
    )
    assert asset_res.status_code == 201

    ev_res = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "external_event_id": "risk-ev-1",
                    "source": "edr",
                    "source_type": "endpoint",
                    "event_type": "ransomware_activity",
                    "severity": "critical",
                    "hostname": "risk-db-01",
                    "source_ip": "10.1.2.3",
                }
            ]
        },
    )
    assert ev_res.status_code == 202
    events_list = client.get("/api/v1/events", headers=headers_a)
    assert events_list.status_code == 200
    event_id = events_list.json()[0]["id"]

    inc_res = client.post(
        "/api/v1/incidents",
        headers=headers_a,
        json={
            "title": "Critical Ransomware Containment",
            "severity": "critical",
            "event_ids": [event_id],
            "assignee_id": user_a_id,
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]

    # Resolve incident so MTTR is computed
    status_res = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=headers_a,
        json={"status": "resolved", "resolution_notes": "Contained and remediated"},
    )
    assert status_res.status_code == 200

    dash = client.get("/api/v1/analytics/dashboard", headers=headers_a)
    assert dash.status_code == 200
    body = dash.json()
    assert body["total_events"] >= 1
    assert body["total_incidents"] == 1
    assert body["resolved_incidents"] == 1
    assert body["critical_high_incidents"] == 1
    assert body["mttd_minutes"] >= 0.0
    assert body["mttr_minutes"] >= 0.0
    assert len(body["asset_risk_scores"]) == 1
    assert body["asset_risk_scores"][0]["hostname"] == "risk-db-01"
    assert len(body["analyst_workload"]) == 1
    assert body["analyst_workload"][0]["assigned_incidents"] == 1

    # Tenant B should see zero events/incidents
    dash_b = client.get("/api/v1/analytics/dashboard", headers=headers_b)
    assert dash_b.status_code == 200
    assert dash_b.json()["total_events"] == 0
    assert dash_b.json()["total_incidents"] == 0

    trends = client.get("/api/v1/analytics/threat-trends?days=7", headers=headers_a)
    assert trends.status_code == 200
    assert trends.json()["days"] == 7
    assert len(trends.json()["series"]) == 7
    assert sum(p["events"] for p in trends.json()["series"]) >= 1

    metrics = client.get("/api/v1/analytics/incident-metrics", headers=headers_a)
    assert metrics.status_code == 200
    m_body = metrics.json()
    assert m_body["total_incidents"] == 1
    assert m_body["resolved_incidents"] == 1
    assert m_body["resolution_rate"] == 100.0
    assert m_body["by_severity"]["critical"] == 1


def test_report_generation_pdf_and_csv(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    token, _ = _register_org(client, "reports@sentinelx.test", "Reports Org")
    headers = {"Authorization": f"Bearer {token}"}

    pdf_res = client.post(
        "/api/v1/ai/generate-report",
        headers=headers,
        json={"report_type": "incident", "format": "pdf"},
    )
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"].startswith("application/pdf")
    assert pdf_res.content.startswith(b"%PDF-1.4")

    csv_res = client.post(
        "/api/v1/ai/generate-report",
        headers=headers,
        json={"report_type": "vulnerability", "format": "csv"},
    )
    assert csv_res.status_code == 200
    assert csv_res.headers["content-type"].startswith("text/csv")
    assert "report_id,report_type" in csv_res.text


def test_notifications_rules_escalations_reminders_and_scheduled_reports(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = isolated_client
    token, user_id = _register_org(client, "notif@sentinelx.test", "Notif Org")
    headers = {"Authorization": f"Bearer {token}"}

    # Configure notification rule
    rule_res = client.post(
        "/api/v1/notifications/rules",
        headers=headers,
        json={
            "name": "Critical Incident Rule",
            "event_type": "incident.critical",
            "channel": "both",
            "severity_threshold": "high",
            "recipient_emails": ["oncall@sentinelx.test"],
        },
    )
    assert rule_res.status_code == 201
    rule_id = rule_res.json()["id"]

    assign_rule_res = client.post(
        "/api/v1/notifications/rules",
        headers=headers,
        json={
            "name": "Assignment Notification Rule",
            "event_type": "incident.assigned",
            "channel": "both",
            "severity_threshold": "low",
            "recipient_emails": ["analyst@sentinelx.test"],
        },
    )
    assert assign_rule_res.status_code == 201

    # Create critical incident -> triggers critical alert + assignment notifications & workflow history
    inc_res = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Database Exfiltration Alert",
            "severity": "critical",
            "assignee_id": user_id,
        },
    )
    assert inc_res.status_code == 201
    inc_id = inc_res.json()["id"]

    notifs_res = client.get("/api/v1/notifications", headers=headers)
    assert notifs_res.status_code == 200
    notifs = notifs_res.json()
    assert len(notifs) >= 2
    assert any(n["channel"] == "in_app" for n in notifs)
    assert any(n["channel"] == "email" for n in notifs)

    # Mark first unread notification as read
    unread = next(n for n in notifs if not n["is_read"])
    read_res = client.post(f"/api/v1/notifications/{unread['id']}/read", headers=headers)
    assert read_res.status_code == 200
    assert read_res.json()["is_read"] is True

    # Run escalation workflow
    esc_res = client.post(
        "/api/v1/notifications/escalations/run",
        headers=headers,
        json={"incident_id": inc_id, "threshold_minutes": 0, "escalate_to_emails": ["ciso@sentinelx.test"]},
    )
    assert esc_res.status_code == 200
    assert esc_res.json()["triggered_count"] >= 1

    # Create a vulnerability scan + remediation task due soon, then run SLA reminders
    scan_res = client.post(
        "/api/v1/vulnerability-scans",
        headers=headers,
        json={
            "scanner_name": "trivy",
            "scan_type": "container",
            "findings": [
                {
                    "cve_id": "CVE-2025-9999",
                    "title": "Critical OpenSSL Bug",
                    "severity": "critical",
                    "cvss_score": 9.8,
                    "hostname": "api-node-01",
                }
            ],
        },
    )
    assert scan_res.status_code == 201
    vuln_res = client.get("/api/v1/vulnerabilities", headers=headers)
    assert vuln_res.status_code == 200
    asset_vuln_id = vuln_res.json()[0]["affected_assets"][0]["asset_vulnerability_id"]

    task_res = client.post(
        "/api/v1/remediation-tasks",
        headers=headers,
        json={
            "asset_vulnerability_id": asset_vuln_id,
            "title": "Patch OpenSSL immediately",
            "priority": "critical",
            "assigned_to_id": user_id,
            "due_at": (datetime.now(UTC) + timedelta(hours=2)).isoformat(),
        },
    )
    assert task_res.status_code == 201

    rem_res = client.post(
        "/api/v1/notifications/remediation-reminders/run",
        headers=headers,
        json={"within_hours": 24},
    )
    assert rem_res.status_code == 200
    assert rem_res.json()["triggered_count"] >= 1

    # Create and run scheduled report
    sched_res = client.post(
        "/api/v1/notifications/scheduled-reports",
        headers=headers,
        json={
            "name": "Weekly Executive Brief",
            "report_type": "executive",
            "format": "pdf",
            "schedule_cron": "0 8 * * 1",
            "recipient_emails": ["exec@sentinelx.test"],
        },
    )
    assert sched_res.status_code == 201
    sched_id = sched_res.json()["id"]

    run_sched_res = client.post(f"/api/v1/notifications/scheduled-reports/{sched_id}/run", headers=headers)
    assert run_sched_res.status_code == 200
    assert run_sched_res.json()["triggered_count"] >= 1

    # Verify workflow execution history has all workflow types
    wf_res = client.get("/api/v1/notifications/workflows", headers=headers)
    assert wf_res.status_code == 200
    wf_types = {w["workflow_type"] for w in wf_res.json()}
    assert "critical_incident_alert" in wf_types
    assert "incident_assignment" in wf_types
    assert "escalation" in wf_types
    assert "remediation_reminder" in wf_types
    assert "scheduled_report" in wf_types

    # Toggle rule inactive
    patch_res = client.patch(
        f"/api/v1/notifications/rules/{rule_id}",
        headers=headers,
        json={"is_active": False},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["is_active"] is False
    _ = session_factory
