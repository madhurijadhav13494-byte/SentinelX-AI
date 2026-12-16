from unittest.mock import patch

from fastapi.testclient import TestClient


def test_api_v1_status_contract(api_client: TestClient) -> None:
    response = api_client.get("/api/v1/status")
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {"api_version", "service", "environment", "status", "stack"}
    assert body["api_version"] == "v1"


def test_api_health_contract(api_client: TestClient) -> None:
    with (
        patch("app.main._check_postgres", return_value=True),
        patch("app.main._check_redis", return_value=True),
        patch("app.main._check_storage", return_value=True),
    ):
        response = api_client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "postgresql" in body["dependencies"]
    assert "redis" in body["dependencies"]
    assert "storage" in body["dependencies"]
