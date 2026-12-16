from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base, get_db
from app.main import app


def test_concurrent_api_status_burst(api_client: TestClient) -> None:
    """Verify baseline API endpoints sustain concurrent requests cleanly."""
    request_count = 20
    start = time.perf_counter()

    def _hit(_: int) -> int:
        return api_client.get("/api/v1/status").status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(_hit, range(request_count)))

    elapsed = time.perf_counter() - start
    assert all(code == 200 for code in statuses)
    assert elapsed < 5.0


def test_stress_synthetic_event_ingestion_and_query_burst(tmp_path: Path) -> None:
    """Verify synthetic security event ingestion and listing under concurrent load."""
    db_file = tmp_path / "load_stress.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with (
            patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True),
            patch("app.workers.kafka_consumer.index_event", return_value=True),
            TestClient(app) as client,
        ):
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": "Load Tester",
                    "email": "loadtest@sentinelx.test",
                    "password": "StrongPassword123!",
                    "organization_name": "LoadTest Org",
                },
            )
            assert reg.status_code == 201
            token = reg.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}

            def _ingest(idx: int) -> int:
                resp = client.post(
                    "/api/v1/events/ingest",
                    headers=headers,
                    json={
                        "source_name": "stress-edr",
                        "source_type": "edr",
                        "event_type": "suspicious_process",
                        "severity": "high" if idx % 2 == 0 else "medium",
                        "hostname": f"stress-host-{idx % 5}",
                        "source_ip": f"10.0.1.{10 + idx}",
                        "raw_payload": {"pid": 1000 + idx, "cmd": "whoami"},
                    },
                )
                return resp.status_code

            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as pool:
                ingest_codes = list(pool.map(_ingest, range(24)))
            elapsed = time.perf_counter() - start

            assert all(code in {201, 202} for code in ingest_codes), f"Unexpected ingest codes: {ingest_codes}"
            assert elapsed < 10.0

            list_resp = client.get("/api/v1/events?limit=50", headers=headers)
            assert list_resp.status_code == 200
            assert len(list_resp.json()) >= 24
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_nfr_001_sustained_event_ingestion_throughput_and_alert_latency(tmp_path: Path) -> None:
    """NFR-001: Sustain defined events/sec throughput and low-latency alert processing under stress."""
    target_events_per_sec = 40.0
    max_p95_alert_latency_ms = 250.0
    batch_count = 10
    events_per_batch = 20
    total_events = batch_count * events_per_batch

    db_file = tmp_path / "nfr001_stress.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with (
            patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True),
            patch("app.workers.kafka_consumer.index_event", return_value=True),
            TestClient(app) as client,
        ):
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": "NFR001 Load Tester",
                    "email": "nfr001@sentinelx.test",
                    "password": "StrongPassword123!",
                    "organization_name": "NFR001 Load Org",
                },
            )
            assert reg.status_code == 201
            headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

            rule_resp = client.post(
                "/api/v1/detection-rules",
                headers=headers,
                json={
                    "name": "NFR001 High-Throughput Brute Force Rule",
                    "technique": "brute_force",
                    "severity": "high",
                    "is_enabled": True,
                    "condition_json": {
                        "event_types": ["failed_login"],
                        "threshold_count": 3,
                        "window_seconds": 300,
                        "group_by": "source_ip",
                    },
                },
            )
            assert rule_resp.status_code == 201

            def _send_batch(batch_idx: int) -> tuple[int, int, float]:
                events = [
                    {
                        "external_event_id": f"nfr001-{batch_idx}-{item_idx}",
                        "source": "nfr001-sshd",
                        "source_type": "server",
                        "event_type": "failed_login",
                        "severity": "high",
                        "source_ip": f"198.51.100.{10 + batch_idx}",
                        "actor": "root",
                        "outcome": "failure",
                    }
                    for item_idx in range(events_per_batch)
                ]
                t0 = time.perf_counter()
                resp = client.post("/api/v1/events/ingest", headers=headers, json={"events": events})
                dt_ms = (time.perf_counter() - t0) * 1000.0
                processed = resp.json().get("processed_count", 0) if resp.status_code == 202 else 0
                return resp.status_code, processed, dt_ms

            overall_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as pool:
                batch_results = list(pool.map(_send_batch, range(batch_count)))
            overall_elapsed = time.perf_counter() - overall_start

            assert all(code == 202 for code, _, _ in batch_results), f"Pipeline failure in batch: {batch_results}"
            total_processed = sum(proc for _, proc, _ in batch_results)
            assert total_processed == total_events

            actual_eps = total_processed / overall_elapsed
            assert actual_eps >= target_events_per_sec, (
                f"Throughput {actual_eps:.2f} eps below target {target_events_per_sec:.2f} eps"
            )

            per_event_latencies_ms = sorted(dt_ms / events_per_batch for _, _, dt_ms in batch_results)
            p95_idx = max(0, int(0.95 * len(per_event_latencies_ms)) - 1)
            p95_latency_ms = per_event_latencies_ms[p95_idx]
            assert p95_latency_ms <= max_p95_alert_latency_ms, (
                f"p95 event/alert latency {p95_latency_ms:.2f} ms exceeded {max_p95_alert_latency_ms:.2f} ms"
            )

            alerts_resp = client.get("/api/v1/alerts?limit=100", headers=headers)
            assert alerts_resp.status_code == 200
            assert len(alerts_resp.json()) >= 1
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
