from fastapi.testclient import TestClient

from app.database import create_db_engine
from app.workers.celery_app import celery_app
from app.workers.kafka_topics import DEFAULT_TOPICS
from app.workers.tasks import ingest_pipeline_tick


def test_pipeline_components_wired() -> None:
    assert create_db_engine("") is None
    assert len(DEFAULT_TOPICS) >= 3
    assert "app.workers.tasks" in celery_app.conf.include
    assert ingest_pipeline_tick()["status"] == "ready"


def test_api_status_exposes_approved_full_stack(api_client: TestClient) -> None:
    response = api_client.get("/api/v1/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ready"
    stack = payload["stack"]
    flattened = {tech for items in stack.values() for tech in items}
    expected = {
        "React",
        "TypeScript",
        "Tailwind CSS",
        "Recharts",
        "WebSockets",
        "Python",
        "FastAPI",
        "Pydantic",
        "SQLAlchemy",
        "PostgreSQL",
        "pgvector",
        "Redis",
        "OpenSearch",
        "Object Storage",
        "Apache Kafka",
        "Celery",
        "LangChain",
        "RAG",
        "Scikit-learn",
        "XGBoost",
        "Embedding Models",
    }
    assert expected.issubset(flattened)
