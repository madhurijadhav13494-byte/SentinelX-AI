from pathlib import Path
from unittest.mock import patch

from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError

from app.database import Base, normalize_database_url, ping_database
from app.main import app
from app.workers.celery_app import celery_app, heartbeat
from app.workers.kafka_topics import DEFAULT_TOPICS, SECURITY_EVENTS_RAW_TOPIC, build_new_topics
from app.workers.tasks import process_security_event

client = TestClient(app)
ROOT = Path(__file__).resolve().parents[2]


def test_root_endpoint_returns_service_metadata() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "service": "sentinelx-ai-backend",
        "status": "running",
    }


def test_api_v1_status_endpoint() -> None:
    response = client.get("/api/v1/status")
    assert response.status_code == 200
    data = response.json()
    assert data["api_version"] == "v1"
    assert data["service"] == "sentinelx-ai-backend"
    assert data["status"] == "ready"


def test_health_endpoint_ok_when_dependencies_healthy() -> None:
    with (
        patch("app.main._check_postgres", return_value=True),
        patch("app.main._check_redis", return_value=True),
        patch("app.main._check_storage", return_value=True),
    ):
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "dependencies": {"postgresql": "ok", "redis": "ok", "storage": "ok"},
    }


def test_health_endpoint_degraded_when_dependency_fails() -> None:
    with (
        patch("app.main._check_postgres", return_value=False),
        patch("app.main._check_redis", side_effect=ConnectionError("refused")),
        patch("app.main._check_storage", return_value=True),
    ):
        response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {
        "status": "degraded",
        "dependencies": {
            "postgresql": "error",
            "redis": "error: ConnectionError",
            "storage": "ok",
        },
    }


def test_sqlalchemy_database_helpers() -> None:
    assert normalize_database_url("postgresql://u:p@host:5432/db") == "postgresql+psycopg://u:p@host:5432/db"
    assert ping_database("") is False
    assert hasattr(Base, "metadata")


def test_alembic_configuration_and_baseline_revision() -> None:
    alembic_ini = ROOT / "backend" / "alembic.ini"
    alembic_dir = ROOT / "backend" / "alembic"
    assert alembic_ini.is_file()
    assert (alembic_dir / "env.py").is_file()

    cfg = Config(str(alembic_ini))
    cfg.set_main_option("script_location", str(alembic_dir))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    revisions = [rev.revision for rev in script.walk_revisions()]
    assert "0001_initial_baseline" in revisions
    assert "0002_auth_models" in revisions
    assert "0003_full_domain_schema" in revisions
    assert "0004_detection_and_alerts" in revisions
    assert heads == ["0007_notification_workflows"]


def test_celery_heartbeat_task_and_schedule() -> None:
    assert heartbeat() == {"status": "alive"}
    assert "system-heartbeat" in celery_app.conf.beat_schedule
    assert celery_app.conf.beat_schedule["system-heartbeat"]["task"] == "app.workers.celery_app.heartbeat"


def test_kafka_topics_and_event_worker_task() -> None:
    topics = build_new_topics()
    assert len(topics) == len(DEFAULT_TOPICS)
    assert any(t.topic == SECURITY_EVENTS_RAW_TOPIC for t in topics)

    result = process_security_event({"event_id": "evt-1", "source": "firewall", "severity": "high"})
    assert result["status"] == "processed"
    assert result["event_id"] == "evt-1"
    assert result["topic"] == SECURITY_EVENTS_RAW_TOPIC

    with pytest.raises(ValidationError):
        process_security_event({"event_id": "", "source": ""})
