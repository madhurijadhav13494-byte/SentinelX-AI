from __future__ import annotations

from collections.abc import Generator
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.models import Organization
from app.database import Base, get_db
from app.main import app
from app.workers.kafka_consumer import process_streaming_event


@pytest.fixture()
def isolated_db_client() -> Generator[tuple[TestClient, sessionmaker[Session]], None, None]:
    """Provide a TestClient with an isolated SQLite database for recovery tests."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)

    def _override_get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client, factory
    app.dependency_overrides.clear()
    engine.dispose()


def test_health_degrades_and_recovers_across_dependency_failures(api_client: TestClient) -> None:
    """Verify /health reports 503 degraded when dependencies fail and recovers to 200 ok."""
    with (
        patch("app.main._check_postgres", return_value=False),
        patch("app.main._check_redis", return_value=True),
        patch("app.main._check_storage", return_value=True),
    ):
        degraded = api_client.get("/health")
    assert degraded.status_code == 503
    assert degraded.json()["status"] == "degraded"
    assert degraded.json()["dependencies"]["postgresql"] == "error"

    with (
        patch("app.main._check_postgres", return_value=True),
        patch("app.main._check_redis", return_value=False),
        patch("app.main._check_storage", return_value=True),
    ):
        redis_down = api_client.get("/health")
    assert redis_down.status_code == 503
    assert redis_down.json()["dependencies"]["redis"] == "error"

    with (
        patch("app.main._check_postgres", return_value=True),
        patch("app.main._check_redis", return_value=True),
        patch("app.main._check_storage", return_value=True),
    ):
        recovered = api_client.get("/health")
    assert recovered.status_code == 200
    assert recovered.json()["status"] == "ok"


def test_stream_pipeline_quarantines_corrupt_event_and_recovers(
    isolated_db_client: tuple[TestClient, sessionmaker[Session]],
) -> None:
    """Verify malformed events are quarantined to DLQ without halting subsequent valid events."""
    _client, factory = isolated_db_client
    with factory() as db:
        org = Organization(name="Recovery Org", slug="recovery-org")
        db.add(org)
        db.commit()

        with (
            patch("app.workers.kafka_consumer.publish_kafka_event", return_value=True),
            patch("app.workers.kafka_consumer.index_event", return_value=True),
        ):
            bad_result = process_streaming_event(
                db,
                organization_id=org.id,
                raw_event=b"{not-valid-json",
            )
            assert bad_result["status"] == "quarantined"

            valid_payload = {
                "external_event_id": "recovery-evt-1",
                "source": "edr",
                "source_type": "edr",
                "event_type": "suspicious_process",
                "severity": "high",
                "source_ip": "192.0.2.50",
                "hostname": "recovery-host-01",
                "raw_payload": {"process": "powershell.exe"},
            }
            good_result = process_streaming_event(
                db,
                organization_id=org.id,
                raw_event=valid_payload,
            )
            assert good_result["status"] in {"processed", "indexed"}
