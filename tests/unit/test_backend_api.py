from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.workers.celery_app import celery_app, heartbeat

client = TestClient(app)


def test_root_endpoint_returns_service_metadata() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "service": "sentinelx-ai-backend",
        "status": "running",
    }


def test_health_endpoint_ok_when_dependencies_healthy() -> None:
    with (
        patch("app.main._check_postgres", return_value=True),
        patch("app.main._check_redis", return_value=True),
    ):
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "dependencies": {"postgresql": "ok", "redis": "ok"},
    }


def test_health_endpoint_degraded_when_dependency_fails() -> None:
    with (
        patch("app.main._check_postgres", return_value=False),
        patch("app.main._check_redis", side_effect=ConnectionError("refused")),
    ):
        response = client.get("/health")
    assert response.status_code == 503
    assert response.json() == {
        "status": "degraded",
        "dependencies": {
            "postgresql": "error",
            "redis": "error: ConnectionError",
        },
    }


def test_celery_heartbeat_task_and_schedule() -> None:
    assert heartbeat() == {"status": "alive"}
    assert "system-heartbeat" in celery_app.conf.beat_schedule
    assert celery_app.conf.beat_schedule["system-heartbeat"]["task"] == "app.workers.celery_app.heartbeat"
