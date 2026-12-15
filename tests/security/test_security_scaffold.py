from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.config import get_settings
from app.workers.tasks import SecurityEventEnvelope


def test_public_endpoints_do_not_leak_secrets(api_client: TestClient) -> None:
    for path in ("/", "/api/v1/status"):
        response = api_client.get(path)
        assert response.status_code == 200
        text = response.text.lower()
        assert "password" not in text
        assert "secret_key" not in text


def test_cors_origins_parsed_safely() -> None:
    settings = get_settings()
    origins = settings.cors_origin_list()
    assert isinstance(origins, list)
    assert "*" not in origins


def test_event_envelope_rejects_empty_required_fields() -> None:
    with pytest.raises(ValidationError):
        SecurityEventEnvelope(event_id="", source="sensor-1")
