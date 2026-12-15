from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.detection.ml import score_event_anomaly
from app.events.normalization import NormalizedSecurityEvent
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
    }


def test_configurable_detection_rules_and_bruteforce_firing(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register_org(client, "det-a@sentinelx.test", "Detection Org A")
    tenant_b = _register_org(client, "det-b@sentinelx.test", "Detection Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # Create a configurable brute-force detection rule
    rule_resp = client.post(
        "/api/v1/detection-rules",
        headers=headers_a,
        json={
            "name": "SSH Brute Force Threshold 3",
            "description": "Triggers when 3+ failed logins occur from the same IP in 5 minutes",
            "technique": "brute_force",
            "severity": "high",
            "is_enabled": True,
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110",
            "condition_json": {
                "event_types": ["failed_login"],
                "threshold_count": 3,
                "window_seconds": 300,
                "group_by": "source_ip",
            },
        },
    )
    assert rule_resp.status_code == 201
    rule = rule_resp.json()
    assert rule["name"] == "SSH Brute Force Threshold 3"
    assert rule["technique"] == "brute_force"

    # Duplicate rule name in same tenant -> 409
    dup_resp = client.post(
        "/api/v1/detection-rules",
        headers=headers_a,
        json={
            "name": "SSH Brute Force Threshold 3",
            "technique": "brute_force",
            "severity": "high",
        },
    )
    assert dup_resp.status_code == 409

    # List rules scoped to tenant A vs tenant B
    list_a = client.get("/api/v1/detection-rules", headers=headers_a)
    assert list_a.status_code == 200
    assert len(list_a.json()) == 1

    list_b = client.get("/api/v1/detection-rules", headers=headers_b)
    assert list_b.status_code == 200
    assert len(list_b.json()) == 0

    # Cross-tenant rule access -> 403
    cross_rule = client.get(f"/api/v1/detection-rules/{rule['id']}", headers=headers_b)
    assert cross_rule.status_code == 403

    # Ingest 2 failed_login events from 198.51.100.42 -> rule threshold (3) not yet met
    for idx in range(2):
        resp = client.post(
            "/api/v1/events/ingest",
            headers=headers_a,
            json={
                "external_event_id": f"bf-ev-{idx}",
                "source": "sshd",
                "source_type": "server",
                "event_type": "failed_login",
                "severity": "medium",
                "source_ip": "198.51.100.42",
                "actor": "root",
                "outcome": "failure",
                "timestamp": datetime.now(UTC).isoformat(),
            },
        )
        assert resp.status_code == 202

    alerts_before = client.get("/api/v1/alerts?technique=brute_force", headers=headers_a)
    assert alerts_before.status_code == 200
    assert len(alerts_before.json()) == 0

    # 3rd failed_login event triggers the configured brute-force rule
    resp_3 = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "external_event_id": "bf-ev-2",
            "source": "sshd",
            "source_type": "server",
            "event_type": "failed_login",
            "severity": "medium",
            "source_ip": "198.51.100.42",
            "actor": "root",
            "outcome": "failure",
            "timestamp": datetime.now(UTC).isoformat(),
        },
    )
    assert resp_3.status_code == 202
    assert resp_3.json()["results"][0]["alerts_created"] >= 1

    alerts_after = client.get("/api/v1/alerts?technique=brute_force", headers=headers_a)
    assert alerts_after.status_code == 200
    bf_alerts = alerts_after.json()
    assert len(bf_alerts) == 1
    alert = bf_alerts[0]
    assert alert["rule_id"] == rule["id"]
    assert alert["severity"] in {"high", "critical"}
    assert alert["detection_source"] == "rule_engine"
    assert "SSH Brute Force Threshold 3" in alert["explainability"]["summary"]
    assert alert["explainability"]["observed_count"] == 3

    # Tenant B cannot see Tenant A's alerts
    alerts_b = client.get("/api/v1/alerts", headers=headers_b)
    assert alerts_b.status_code == 200
    assert len(alerts_b.json()) == 0

    cross_alert = client.get(f"/api/v1/alerts/{alert['id']}", headers=headers_b)
    assert cross_alert.status_code == 403


def test_all_five_detection_techniques_and_alert_triage(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant = _register_org(client, "techniques@sentinelx.test", "Techniques Org")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    now_iso = datetime.now(UTC).isoformat()
    events = [
        {
            "external_event_id": "tech-bf",
            "source": "idp",
            "source_type": "cloud",
            "event_type": "brute_force",
            "severity": "high",
            "source_ip": "203.0.113.10",
            "actor": "admin@sentinelx.test",
            "timestamp": now_iso,
        },
        {
            "external_event_id": "tech-login",
            "source": "idp",
            "source_type": "cloud",
            "event_type": "suspicious_login",
            "severity": "high",
            "source_ip": "203.0.113.55",
            "actor": "alice@sentinelx.test",
            "impossible_travel": True,
            "timestamp": now_iso,
        },
        {
            "external_event_id": "tech-net",
            "source": "firewall",
            "source_type": "network",
            "event_type": "data_exfiltration",
            "severity": "high",
            "source_ip": "10.0.1.25",
            "destination_ip": "198.51.100.99",
            "bytes_out": 85000000,
            "destination_port": 4444,
            "timestamp": now_iso,
        },
        {
            "external_event_id": "tech-priv",
            "source": "linux-auditd",
            "source_type": "server",
            "event_type": "privilege_escalation",
            "severity": "high",
            "hostname": "db-prod-01",
            "actor": "svc-web",
            "command_line": "sudo su - root",
            "timestamp": now_iso,
        },
        {
            "external_event_id": "tech-proc",
            "source": "edr-agent",
            "source_type": "endpoint",
            "event_type": "suspicious_process",
            "severity": "critical",
            "hostname": "ws-finance-04",
            "actor": "jdoe",
            "command_line": "powershell -enc SQBFAFgA",
            "timestamp": now_iso,
        },
    ]

    ingest_resp = client.post("/api/v1/events/ingest", headers=headers, json={"events": events})
    assert ingest_resp.status_code == 202
    assert ingest_resp.json()["processed_count"] == 5

    alerts_resp = client.get("/api/v1/alerts?sort_by=risk_score&sort_order=desc", headers=headers)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    techniques_seen = {a["technique"] for a in alerts}
    assert {
        "brute_force",
        "suspicious_login",
        "unusual_network",
        "privilege_escalation",
        "suspicious_file_process",
    }.issubset(techniques_seen)

    for alert in alerts:
        assert alert["severity"] in {"critical", "high", "medium", "low", "info"}
        assert "summary" in alert["explainability"]
        assert alert["explainability"]["summary"]

    # Verify alert status update
    first_alert_id = alerts[0]["id"]
    patch_resp = client.patch(
        f"/api/v1/alerts/{first_alert_id}",
        headers=headers,
        json={"status": "acknowledged"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "acknowledged"


def test_ml_anomaly_detection_scoring_and_explainability() -> None:
    normal_event = NormalizedSecurityEvent(
        event_id="norm-1",
        source="web-proxy",
        source_type="application",
        event_type="http_request",
        severity="info",
        timestamp=datetime(2026, 12, 15, 14, 0, tzinfo=UTC),
        ingested_at=datetime(2026, 12, 15, 14, 0, tzinfo=UTC),
        attributes={"bytes_out": 512, "bytes_in": 1024, "destination_port": 443},
    )
    normal_result = score_event_anomaly(normal_event)
    assert normal_result.is_anomaly is False
    assert normal_result.combined_score < 0.65

    anomalous_event = NormalizedSecurityEvent(
        event_id="anom-1",
        source="firewall",
        source_type="network",
        event_type="data_exfiltration",
        severity="critical",
        timestamp=datetime(2026, 12, 15, 3, 15, tzinfo=UTC),
        ingested_at=datetime(2026, 12, 15, 3, 15, tzinfo=UTC),
        attributes={"bytes_out": 250_000_000, "bytes_in": 2048, "destination_port": 4444},
    )
    anom_result = score_event_anomaly(anomalous_event)
    assert anom_result.is_anomaly is True
    assert anom_result.combined_score >= 0.65
    assert anom_result.severity in {"medium", "high", "critical"}
    assert len(anom_result.feature_contributions) > 0
    assert "IsolationForest" in anom_result.summary
    assert "XGBoost" in anom_result.summary
