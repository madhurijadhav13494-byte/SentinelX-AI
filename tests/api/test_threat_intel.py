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


def _register_org(client: TestClient, email: str, org_name: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "StrongPassword123!",
            "full_name": "TI Admin",
            "organization_name": org_name,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    return {
        "access_token": data["access_token"],
        "organization_id": data["organization"]["id"],
    }


def test_threat_intel_feed_lifecycle_and_ioc_enrichment_on_alerts(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register_org(client, "ti-a@sentinelx.test", "TI Org A")
    tenant_b = _register_org(client, "ti-b@sentinelx.test", "TI Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # 1. Register an authorized threat intelligence feed
    src_resp = client.post(
        "/api/v1/threat-intel/sources",
        headers=headers_a,
        json={
            "name": "AlienVault OTX Feed",
            "provider": "AlienVault",
            "feed_url": "https://otx.alienvault.com/api/v1/pulses",
            "source_type": "otx",
            "is_enabled": True,
        },
    )
    assert src_resp.status_code == 201
    source_a = src_resp.json()
    assert source_a["name"] == "AlienVault OTX Feed"
    assert source_a["is_enabled"] is True

    # Duplicate feed name in same tenant -> 409
    dup_src = client.post(
        "/api/v1/threat-intel/sources",
        headers=headers_a,
        json={"name": "AlienVault OTX Feed", "provider": "AlienVault"},
    )
    assert dup_src.status_code == 409

    # 2. Ingest IOCs across all 4 indicator types (IP, domain, URL, file_hash)
    malicious_ip = "203.0.113.99"
    malicious_domain = "evil-c2.example.org"
    malicious_url = "https://evil-c2.example.org/payload.exe"
    malicious_hash = "a" * 64
    expired_ip = "198.51.100.200"

    past_ts = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    ioc_resp = client.post(
        f"/api/v1/threat-intel/sources/{source_a['id']}/indicators",
        headers=headers_a,
        json={
            "indicators": [
                {
                    "indicator_type": "ipv4",
                    "value": malicious_ip,
                    "severity": "critical",
                    "confidence_score": 0.96,
                    "enrichment_data": {"malware_family": "CobaltStrike"},
                },
                {
                    "indicator_type": "domain",
                    "value": "EVIL-C2.EXAMPLE.ORG.",
                    "severity": "high",
                    "confidence_score": 0.9,
                },
                {
                    "indicator_type": "url",
                    "value": malicious_url,
                    "severity": "high",
                    "confidence_score": 0.91,
                },
                {
                    "indicator_type": "sha256",
                    "value": malicious_hash.upper(),
                    "severity": "critical",
                    "confidence_score": 0.99,
                },
                {
                    "indicator_type": "ip",
                    "value": expired_ip,
                    "severity": "high",
                    "confidence_score": 0.85,
                    "expires_at": past_ts,
                },
            ]
        },
    )
    assert ioc_resp.status_code == 201
    ingested_iocs = ioc_resp.json()
    assert len(ingested_iocs) == 5
    assert {item["indicator_type"] for item in ingested_iocs} == {"ip", "domain", "url", "file_hash"}

    # Verify normalized values and source attribution
    listed_iocs = client.get("/api/v1/threat-intel/indicators", headers=headers_a).json()
    assert len(listed_iocs) == 5
    assert all(item["source_name"] == "AlienVault OTX Feed" for item in listed_iocs)

    # Tenant B cannot see Tenant A's feeds or indicators
    assert client.get("/api/v1/threat-intel/sources", headers=headers_b).json() == []
    assert client.get("/api/v1/threat-intel/indicators", headers=headers_b).json() == []

    # 3. Create a detection rule and ingest an event containing IP, domain, URL, and file_hash
    rule_resp = client.post(
        "/api/v1/detection-rules",
        headers=headers_a,
        json={
            "name": "Malicious C2 Beacon",
            "technique": "unusual_network",
            "severity": "medium",
            "is_enabled": True,
            "condition_json": {"event_types": ["c2_beacon"], "threshold_count": 1},
        },
    )
    assert rule_resp.status_code == 201

    ingest_resp = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "external_event_id": "ti-evt-1",
                    "source": "edr-sensor",
                    "source_type": "endpoint",
                    "event_type": "c2_beacon",
                    "severity": "medium",
                    "source_ip": malicious_ip,
                    "actor": "svc-runner",
                    "message": f"Outbound beacon to {malicious_domain}",
                    "url": malicious_url,
                    "sha256": malicious_hash,
                }
            ]
        },
    )
    assert ingest_resp.status_code == 202
    assert ingest_resp.json()["processed_count"] == 1

    # 4. Verify the generated alert is automatically enriched with IOCs, source attribution, and timestamps
    alerts_resp = client.get("/api/v1/alerts?technique=unusual_network", headers=headers_a)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) == 1
    alert = alerts[0]

    # Severity escalated from medium to critical because matched IOCs include critical severity
    assert alert["severity"] == "critical"
    ti_matches = alert["explainability"]["threat_intelligence"]
    matched_values = {(m["indicator_type"], m["value"]) for m in ti_matches}
    assert ("ip", malicious_ip) in matched_values
    assert ("domain", malicious_domain) in matched_values
    assert ("url", malicious_url) in matched_values
    assert ("file_hash", malicious_hash) in matched_values

    for match in ti_matches:
        assert match["is_malicious"] is True
        assert match["source"]["name"] == "AlienVault OTX Feed"
        assert match["source"]["provider"] == "AlienVault"
        assert match["first_seen_at"]
        assert match["last_seen_at"]
        assert match["enriched_at"]

    summary = alert["explainability"]["threat_intel_summary"]
    assert summary["is_known_malicious"] is True
    assert summary["matched_count"] == 4
    assert summary["sources"] == ["AlienVault OTX Feed"]
    assert summary["enriched_at"]

    # 5. Disabled feed and expired IOC must NOT enrich new alerts
    disable_resp = client.patch(
        f"/api/v1/threat-intel/sources/{source_a['id']}",
        headers=headers_a,
        json={"is_enabled": False},
    )
    assert disable_resp.status_code == 200
    assert disable_resp.json()["is_enabled"] is False

    # Syncing into a disabled feed is rejected
    disabled_sync = client.post(
        f"/api/v1/threat-intel/sources/{source_a['id']}/sync",
        headers=headers_a,
        json={"indicators": [{"indicator_type": "ip", "value": "198.51.100.50"}]},
    )
    assert disabled_sync.status_code == 400

    ingest_disabled = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "external_event_id": "ti-evt-2",
                    "source": "edr-sensor",
                    "source_type": "endpoint",
                    "event_type": "c2_beacon",
                    "severity": "medium",
                    "source_ip": expired_ip,
                }
            ]
        },
    )
    assert ingest_disabled.status_code == 202
    alerts_after = client.get("/api/v1/alerts?technique=unusual_network", headers=headers_a).json()
    second_alert = next(a for a in alerts_after if a["id"] != alert["id"])
    assert "threat_intelligence" not in second_alert["explainability"]

    # 6. Re-enable feed, add a new IOC, and test manual POST /api/v1/alerts/{alert_id}/enrich
    client.patch(
        f"/api/v1/threat-intel/sources/{source_a['id']}",
        headers=headers_a,
        json={"is_enabled": True},
    )
    client.post(
        f"/api/v1/threat-intel/sources/{source_a['id']}/sync",
        headers=headers_a,
        json={"indicators": [{"indicator_type": "ip", "value": expired_ip, "severity": "high"}]},
    )
    # Remove expiry via sync by ingesting fresh active IOC? Let's test with a fresh non-expired IP on a 3rd alert
    fresh_ip = "198.51.100.201"
    ingest_third = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "external_event_id": "ti-evt-3",
                    "source": "edr-sensor",
                    "source_type": "endpoint",
                    "event_type": "c2_beacon",
                    "severity": "low",
                    "source_ip": fresh_ip,
                }
            ]
        },
    )
    assert ingest_third.status_code == 202
    alerts_v3 = client.get("/api/v1/alerts?technique=unusual_network", headers=headers_a).json()
    third_alert = next(a for a in alerts_v3 if a["source_ip"] == fresh_ip)
    assert "threat_intelligence" not in third_alert["explainability"]

    client.post(
        f"/api/v1/threat-intel/sources/{source_a['id']}/sync",
        headers=headers_a,
        json={"indicators": [{"indicator_type": "ip", "value": fresh_ip, "severity": "high"}]},
    )
    enrich_resp = client.post(f"/api/v1/alerts/{third_alert['id']}/enrich", headers=headers_a)
    assert enrich_resp.status_code == 200
    enriched = enrich_resp.json()
    assert enriched["severity"] == "high"
    assert enriched["explainability"]["threat_intelligence"][0]["value"] == fresh_ip
    assert enriched["explainability"]["threat_intelligence"][0]["source"]["name"] == "AlienVault OTX Feed"
