from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.models import utc_now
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


def _register_org(client: TestClient, email: str, org_name: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "Sec Admin",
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


def test_scan_import_authorized_validation_and_cvss_prioritization(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _session_factory = isolated_client
    tenant_a = _register_org(client, "vuln-a@sentinelx.test", "Vuln Org A")
    tenant_b = _register_org(client, "vuln-b@sentinelx.test", "Vuln Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # Create a critical asset in Tenant A
    asset_resp = client.post(
        "/api/v1/assets",
        headers=headers_a,
        json={
            "hostname": "prod-db-01",
            "ip_address": "10.30.1.10",
            "asset_type": "database",
            "criticality": "critical",
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Unauthorized scanner should be rejected with 403
    bad_scan = client.post(
        "/api/v1/vulnerability-scans",
        headers=headers_a,
        json={
            "scanner_name": "untrusted-random-scanner",
            "scan_type": "network",
            "findings": [
                {"cve_id": "CVE-2024-6387", "hostname": "prod-db-01", "cvss_score": 8.1},
            ],
        },
    )
    assert bad_scan.status_code == 403
    assert "not an authorized scanner" in bad_scan.json()["detail"]

    # Authorized scanner (trivy) imports multiple CVEs with different CVSS scores
    scan_resp = client.post(
        "/api/v1/vulnerability-scans",
        headers=headers_a,
        json={
            "scanner_name": "trivy",
            "scan_type": "container",
            "target_scope": {"cluster": "prod-us-east"},
            "findings": [
                {
                    "cve_id": "CVE-2023-44487",
                    "asset_id": asset_id,
                    "cvss_score": 7.5,
                },
                {
                    "cve_id": "CVE-2024-3094",
                    "asset_id": asset_id,
                },
                {
                    "cve_id": "CVE-2024-1111",
                    "hostname": "staging-web-02",
                    "title": "Low-risk header leak",
                    "cvss_score": 3.1,
                },
            ],
        },
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    assert scan_data["scanner_name"] == "trivy"
    assert scan_data["status"] == "completed"
    assert scan_data["findings_count"] == 3
    assert len(scan_data["findings"]) == 3

    # Verify CVE enrichment for CVE-2024-3094
    enriched_xz = next(f for f in scan_data["findings"] if f["cve_id"] == "CVE-2024-3094")
    assert enriched_xz["cvss_score"] == 10.0
    assert enriched_xz["severity"] == "critical"
    assert "XZ Utils" in enriched_xz["title"]

    # Verify GET /api/v1/vulnerabilities returns CVSS-prioritized order (descending)
    vuln_list_resp = client.get("/api/v1/vulnerabilities", headers=headers_a)
    assert vuln_list_resp.status_code == 200
    vulns = vuln_list_resp.json()
    assert len(vulns) == 3
    assert [v["cve_id"] for v in vulns] == ["CVE-2024-3094", "CVE-2023-44487", "CVE-2024-1111"]
    assert vulns[0]["cvss_score"] == 10.0
    assert vulns[0]["affected_asset_count"] == 1
    assert vulns[0]["affected_assets"][0]["hostname"] == "prod-db-01"
    assert vulns[0]["affected_assets"][0]["criticality"] == "critical"

    # Verify GET /api/v1/assets/{id}/vulnerabilities
    asset_vulns_resp = client.get(f"/api/v1/assets/{asset_id}/vulnerabilities", headers=headers_a)
    assert asset_vulns_resp.status_code == 200
    asset_vulns = asset_vulns_resp.json()
    assert len(asset_vulns) == 2
    assert [v["cve_id"] for v in asset_vulns] == ["CVE-2024-3094", "CVE-2023-44487"]

    # Tenant B cannot see Tenant A's vulnerabilities or asset vulnerabilities
    assert client.get("/api/v1/vulnerabilities", headers=headers_b).json() == []
    cross_asset_resp = client.get(f"/api/v1/assets/{asset_id}/vulnerabilities", headers=headers_b)
    assert cross_asset_resp.status_code in (403, 404)


def test_remediation_task_sla_tracking_reminders_and_reports(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _session_factory = isolated_client
    tenant_a = _register_org(client, "rem-a@sentinelx.test", "Remediation Org A")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}

    # Create critical asset
    asset_resp = client.post(
        "/api/v1/assets",
        headers=headers_a,
        json={
            "hostname": "crit-auth-01",
            "asset_type": "server",
            "criticality": "critical",
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Import critical CVE on critical asset
    scan_resp = client.post(
        "/api/v1/vulnerability-scans",
        headers=headers_a,
        json={
            "scanner_name": "nessus",
            "scan_type": "host",
            "findings": [
                {
                    "cve_id": "CVE-2021-44228",
                    "asset_id": asset_id,
                    "cvss_score": 10.0,
                }
            ],
        },
    )
    assert scan_resp.status_code == 201
    av_id = scan_resp.json()["findings"][0]["asset_vulnerability_id"]

    # Assign remediation task
    task_resp = client.post(
        "/api/v1/remediation-tasks",
        headers=headers_a,
        json={
            "asset_vulnerability_id": av_id,
            "assigned_to_id": tenant_a["user_id"],
            "description": "Upgrade Log4j2 to >= 2.17.1 immediately",
            "schedule_reminder": True,
        },
    )
    assert task_resp.status_code == 201
    task = task_resp.json()
    task_id = task["id"]
    assert task["priority"] == "critical"
    assert task["sla_status"] == "on_track"
    assert task["reminder_scheduled"] is True
    assert task["hours_remaining"] is not None
    assert 10.0 <= task["hours_remaining"] <= 12.5

    # Trigger manual reminder
    remind_resp = client.post(f"/api/v1/remediation-tasks/{task_id}/remind", headers=headers_a)
    assert remind_resp.status_code == 200
    assert remind_resp.json()["task_id"] == task_id
    assert "CVE-2021-44228" in remind_resp.json()["message"]

    # Simulate breached SLA by setting due_at in the past
    past_due = (utc_now() - timedelta(hours=2)).isoformat()
    breach_resp = client.patch(
        f"/api/v1/remediation-tasks/{task_id}",
        headers=headers_a,
        json={"due_at": past_due},
    )
    assert breach_resp.status_code == 200
    assert breach_resp.json()["sla_status"] == "breached"

    # Generate vulnerability & SLA report
    report_resp = client.post("/api/v1/vulnerabilities/reports", headers=headers_a)
    assert report_resp.status_code == 201
    report = report_resp.json()
    assert report["report_type"] == "vulnerability_summary"
    assert report["summary"]["total_vulnerabilities"] == 1
    assert report["summary"]["critical_asset_open_exposures"] == 1
    assert report["summary"]["sla_breakdown"]["breached"] == 1

    # Complete remediation task -> resolves asset vulnerability
    complete_resp = client.patch(
        f"/api/v1/remediation-tasks/{task_id}",
        headers=headers_a,
        json={"status": "completed"},
    )
    assert complete_resp.status_code == 200
    assert complete_resp.json()["status"] == "completed"
    assert complete_resp.json()["sla_status"] == "completed"

    asset_vulns = client.get(f"/api/v1/assets/{asset_id}/vulnerabilities", headers=headers_a).json()
    assert asset_vulns[0]["status"] == "resolved"
    assert asset_vulns[0]["remediation_tasks"][0]["status"] == "completed"

    # Reports list returns generated report
    reports_list = client.get("/api/v1/vulnerabilities/reports", headers=headers_a)
    assert reports_list.status_code == 200
    assert len(reports_list.json()) >= 1
    assert uuid.UUID(reports_list.json()[0]["id"])
