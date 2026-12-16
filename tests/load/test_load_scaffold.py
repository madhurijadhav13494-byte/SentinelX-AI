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
