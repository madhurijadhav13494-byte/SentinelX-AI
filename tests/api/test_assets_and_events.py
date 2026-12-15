from __future__ import annotations

from collections.abc import Generator
import uuid

from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.vulnerabilities.models import AssetVulnerability, Vulnerability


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


def test_asset_crud_owners_software_activity_and_vulnerability_links(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, session_factory = isolated_client
    tenant_a = _register_org(client, "assets-a@sentinelx.test", "Asset Org A")
    headers = {"Authorization": f"Bearer {tenant_a['access_token']}"}

    create_resp = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "hostname": "prod-api-01",
            "ip_address": "10.20.1.15",
            "asset_type": "server",
            "operating_system": "Ubuntu 24.04 LTS",
            "environment": "production",
            "criticality": "critical",
            "status": "active",
            "owners": [
                {
                    "owner_name": "Alice SecOps",
                    "owner_email": "alice@sentinelx.test",
                    "department": "Platform Security",
                }
            ],
            "software_items": [
                {"name": "openssl", "version": "3.0.13", "vendor": "OpenSSL"},
                {"name": "nginx", "version": "1.26.0", "vendor": "F5"},
            ],
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    asset_id = created["id"]
    assert created["hostname"] == "prod-api-01"
    assert created["criticality"] == "critical"
    assert created["operating_system"] == "Ubuntu 24.04 LTS"
    assert len(created["owners"]) == 1
    assert len(created["software_items"]) == 2
    assert created["is_vulnerable"] is False
    assert created["risk_status"] == "healthy"
    assert any(log["activity_type"] == "asset.created" for log in created["activity_logs"])

    # Update asset criticality, status, and software
    update_resp = client.put(
        f"/api/v1/assets/{asset_id}",
        headers=headers,
        json={
            "status": "maintenance",
            "criticality": "high",
            "software_items": [
                {"name": "openssl", "version": "3.0.14", "vendor": "OpenSSL"},
            ],
        },
    )
    assert update_resp.status_code == 200
    updated = update_resp.json()
    assert updated["status"] == "maintenance"
    assert updated["criticality"] == "high"
    assert len(updated["software_items"]) == 1
    assert updated["software_items"][0]["version"] == "3.0.14"
    assert any(log["activity_type"] == "asset.updated" for log in updated["activity_logs"])

    # Link a vulnerability in DB and verify vulnerable-asset identification
    with session_factory() as db:
        org_uuid = uuid.UUID(tenant_a["organization_id"])
        vuln = Vulnerability(
            organization_id=org_uuid,
            cve_id="CVE-2026-0001",
            title="Critical OpenSSL Memory Issue",
            severity="critical",
            cvss_score=9.8,
        )
        db.add(vuln)
        db.flush()
        db.add(
            AssetVulnerability(
                organization_id=org_uuid,
                asset_id=uuid.UUID(asset_id),
                vulnerability_id=vuln.id,
                status="open",
            )
        )
        db.commit()

    detail_resp = client.get(f"/api/v1/assets/{asset_id}", headers=headers)
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["is_vulnerable"] is True
    assert detail["open_vulnerability_count"] == 1
    assert detail["risk_status"] == "vulnerable"
    assert detail["vulnerabilities"][0]["cve_id"] == "CVE-2026-0001"

    list_resp = client.get("/api/v1/assets?vulnerable_only=true", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1
    assert list_resp.json()[0]["id"] == asset_id


def test_asset_rbac_and_tenant_isolation(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register_org(client, "rbac-a@sentinelx.test", "RBAC Org A")
    tenant_b = _register_org(client, "rbac-b@sentinelx.test", "RBAC Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    # Add a SOC Analyst to Tenant A (has assets:read, NOT assets:write)
    add_analyst = client.post(
        "/api/v1/auth/organization/members",
        headers=headers_a,
        json={
            "email": "analyst-a@sentinelx.test",
            "full_name": "SOC Analyst",
            "password": "StrongPassword123!",
            "role": "SOC Analyst",
        },
    )
    assert add_analyst.status_code == 201
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst-a@sentinelx.test", "password": "StrongPassword123!"},
    )
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}

    asset_resp = client.post(
        "/api/v1/assets",
        headers=headers_a,
        json={"hostname": "tenant-a-db", "asset_type": "database", "criticality": "critical"},
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # SOC Analyst can read but cannot write
    assert client.get("/api/v1/assets", headers=analyst_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/assets",
            headers=analyst_headers,
            json={"hostname": "blocked-host"},
        ).status_code
        == 403
    )

    # Tenant B cannot read or update Tenant A's asset
    assert client.get(f"/api/v1/assets/{asset_id}", headers=headers_b).status_code == 403
    assert (
        client.put(
            f"/api/v1/assets/{asset_id}",
            headers=headers_b,
            json={"status": "decommissioned"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/assets", headers=headers_b).json() == []


def test_event_ingest_normalization_and_malformed_quarantine(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant = _register_org(client, "events@sentinelx.test", "Events Org")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    # Register an asset so event links to it by hostname
    asset_resp = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "edge-fw-01", "asset_type": "network", "ip_address": "192.168.10.1"},
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Ingest events from heterogeneous sources (server, network, endpoint)
    batch_resp = client.post(
        "/api/v1/events/ingest",
        headers=headers,
        json={
            "events": [
                {
                    "external_event_id": "srv-101",
                    "source": "linux-syslog",
                    "source_type": "server",
                    "event_type": "ssh_failed_login",
                    "severity": "warn",
                    "timestamp": "2026-12-15T10:00:00Z",
                    "source_ip": "203.0.113.5",
                },
                {
                    "external_event_id": "net-102",
                    "source": "palo-alto-fw",
                    "source_type": "firewall",
                    "event_type": "port_scan_detected",
                    "severity": "crit",
                    "timestamp": "2026-12-15T10:05:00Z",
                    "hostname": "edge-fw-01",
                    "source_ip": "198.51.100.42",
                },
                {
                    "external_event_id": "edr-103",
                    "source": "crowdstrike-edr",
                    "source_type": "endpoint",
                    "event_type": "powershell_encoded_cmd",
                    "severity": "high",
                    "timestamp": "2026-12-15T10:10:00Z",
                },
                {
                    # Malformed event: missing event_type and invalid IP
                    "external_event_id": "bad-104",
                    "source": "unknown-sensor",
                    "severity": "high",
                    "source_ip": "not-an-ip",
                },
            ]
        },
    )
    assert batch_resp.status_code == 202
    batch_data = batch_resp.json()
    assert batch_data["processed_count"] == 3
    assert batch_data["quarantined_count"] == 1

    # Verify normalized events preserve canonical severity, source_type, and link to asset
    events_resp = client.get("/api/v1/events?quarantine_status=none", headers=headers)
    assert events_resp.status_code == 200
    events = events_resp.json()
    assert len(events) == 3

    by_ext = {item["external_event_id"]: item for item in events}
    assert by_ext["srv-101"]["severity"] == "medium"
    assert by_ext["srv-101"]["source_type"] == "server"
    assert by_ext["net-102"]["severity"] == "critical"
    assert by_ext["net-102"]["source_type"] == "network"
    assert by_ext["net-102"]["asset_id"] == asset_id
    assert by_ext["edr-103"]["severity"] == "high"
    assert by_ext["edr-103"]["source_type"] == "endpoint"

    # Verify quarantined event is persisted and queryable
    quarantined_resp = client.get("/api/v1/events?quarantine_status=quarantined", headers=headers)
    assert quarantined_resp.status_code == 200
    quarantined = quarantined_resp.json()
    assert len(quarantined) == 1
    assert quarantined[0]["quarantine_status"] == "quarantined"
    assert quarantined[0]["quarantine_reason"]

    # Verify asset reflects linked security event count and elevated risk
    asset_detail = client.get(f"/api/v1/assets/{asset_id}", headers=headers).json()
    assert asset_detail["security_event_count"] == 1
    assert asset_detail["risk_status"] == "elevated"
    assert any(log["activity_type"] == "event.ingested" for log in asset_detail["activity_logs"])


def test_events_search_filtering_sorting_and_tenant_isolation(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant_a = _register_org(client, "search-a@sentinelx.test", "Search Org A")
    tenant_b = _register_org(client, "search-b@sentinelx.test", "Search Org B")
    headers_a = {"Authorization": f"Bearer {tenant_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {tenant_b['access_token']}"}

    ingest_resp = client.post(
        "/api/v1/events/ingest",
        headers=headers_a,
        json={
            "events": [
                {
                    "external_event_id": "search-1",
                    "source": "aws-cloudtrail",
                    "source_type": "cloud",
                    "event_type": "iam_role_assumed",
                    "severity": "low",
                    "source_ip": "198.51.100.10",
                    "destination_ip": "10.0.0.5",
                    "timestamp": "2026-12-15T08:00:00Z",
                },
                {
                    "external_event_id": "search-2",
                    "source": "palo-alto-fw",
                    "source_type": "network",
                    "event_type": "c2_beacon_blocked",
                    "severity": "critical",
                    "source_ip": "203.0.113.77",
                    "destination_ip": "10.0.0.25",
                    "timestamp": "2026-12-15T10:00:00Z",
                },
                {
                    "external_event_id": "search-3",
                    "source": "crowdstrike-edr",
                    "source_type": "endpoint",
                    "event_type": "credential_dump",
                    "severity": "high",
                    "source_ip": "10.0.0.99",
                    "timestamp": "2026-12-15T09:00:00Z",
                },
            ]
        },
    )
    assert ingest_resp.status_code == 202
    assert ingest_resp.json()["processed_count"] == 3

    # Sort by severity descending: critical -> high -> low
    by_sev_desc = client.get(
        "/api/v1/events?sort_by=severity&sort_order=desc",
        headers=headers_a,
    )
    assert by_sev_desc.status_code == 200
    assert [e["external_event_id"] for e in by_sev_desc.json()] == ["search-2", "search-3", "search-1"]

    # Sort by severity ascending: low -> high -> critical
    by_sev_asc = client.get(
        "/api/v1/events?sort_by=severity&sort_order=asc",
        headers=headers_a,
    )
    assert by_sev_asc.status_code == 200
    assert [e["external_event_id"] for e in by_sev_asc.json()] == ["search-1", "search-3", "search-2"]

    # Sort by occurred_at ascending
    by_time_asc = client.get(
        "/api/v1/events?sort_by=occurred_at&sort_order=asc",
        headers=headers_a,
    )
    assert by_time_asc.status_code == 200
    assert [e["external_event_id"] for e in by_time_asc.json()] == ["search-1", "search-3", "search-2"]

    # Filter by source_type in SQL before limit=1
    cloud_only = client.get(
        "/api/v1/events?source_type=cloud&limit=1",
        headers=headers_a,
    )
    assert cloud_only.status_code == 200
    assert len(cloud_only.json()) == 1
    assert cloud_only.json()[0]["external_event_id"] == "search-1"

    # Search by IP / event_type / source name + time range filter
    ip_search = client.get(
        "/api/v1/events?search=203.0.113.77&start_time=2026-12-15T09:30:00Z&end_time=2026-12-15T10:30:00Z",
        headers=headers_a,
    )
    assert ip_search.status_code == 200
    assert [e["external_event_id"] for e in ip_search.json()] == ["search-2"]

    # Retrieve single event and verify cross-tenant isolation
    event_id = ip_search.json()[0]["id"]
    single_a = client.get(f"/api/v1/events/{event_id}", headers=headers_a)
    assert single_a.status_code == 200
    assert single_a.json()["external_event_id"] == "search-2"

    assert client.get(f"/api/v1/events/{event_id}", headers=headers_b).status_code == 403
    assert client.get("/api/v1/events", headers=headers_b).json() == []

    # Invalid sort_by is rejected with 422
    assert client.get("/api/v1/events?sort_by=invalid_field", headers=headers_a).status_code == 422


def test_duplicate_out_of_order_and_websocket_stream(
    isolated_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    client, _ = isolated_client
    tenant = _register_org(client, "ws-dup@sentinelx.test", "WS Dup Org")
    headers = {"Authorization": f"Bearer {tenant['access_token']}"}

    asset_resp = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "ws-host-01", "asset_type": "server"},
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.json()["id"]

    # Unauthenticated WebSocket is rejected
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/v1/events/ws"):
            pass

    with client.websocket_connect(f"/api/v1/events/ws?token={tenant['access_token']}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"
        assert hello["organization_id"] == tenant["organization_id"]

        # Ingest newer event, duplicate of newer event, and older out-of-order event
        ingest_resp = client.post(
            "/api/v1/events/ingest",
            headers=headers,
            json={
                "events": [
                    {
                        "external_event_id": "dup-ooo-2",
                        "source": "ws-edr",
                        "source_type": "endpoint",
                        "event_type": "process_injection",
                        "severity": "high",
                        "hostname": "ws-host-01",
                        "timestamp": "2026-12-15T12:00:00Z",
                    },
                    {
                        "external_event_id": "dup-ooo-2",
                        "source": "ws-edr",
                        "source_type": "endpoint",
                        "event_type": "process_injection",
                        "severity": "high",
                        "hostname": "ws-host-01",
                        "timestamp": "2026-12-15T12:00:00Z",
                    },
                    {
                        "external_event_id": "dup-ooo-1",
                        "source": "ws-edr",
                        "source_type": "endpoint",
                        "event_type": "suspicious_login",
                        "severity": "medium",
                        "hostname": "ws-host-01",
                        "timestamp": "2026-12-15T11:00:00Z",
                    },
                ]
            },
        )
        assert ingest_resp.status_code == 202
        body = ingest_resp.json()
        assert body["processed_count"] == 2
        assert body["duplicate_count"] == 1

        ws_msg = ws.receive_json()
        assert ws_msg["type"] == "events_ingested"
        assert ws_msg["processed_count"] == 2
        assert ws_msg["duplicate_count"] == 1

    # Asset event count must reflect 2 unique events, not 3
    asset_detail = client.get(f"/api/v1/assets/{asset_id}", headers=headers).json()
    assert asset_detail["security_event_count"] == 2

    # Filter out_of_order=true returns only the late-arriving event
    ooo_events = client.get("/api/v1/events?out_of_order=true", headers=headers).json()
    assert len(ooo_events) == 1
    assert ooo_events[0]["external_event_id"] == "dup-ooo-1"
    assert ooo_events[0]["out_of_order"] is True
