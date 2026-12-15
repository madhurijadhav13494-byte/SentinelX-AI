from app.database import create_db_engine
from app.workers.celery_app import celery_app
from app.workers.kafka_topics import DEFAULT_TOPICS
from app.workers.tasks import ingest_pipeline_tick


def test_pipeline_components_wired() -> None:
    assert create_db_engine("") is None
    assert len(DEFAULT_TOPICS) >= 3
    assert "app.workers.tasks" in celery_app.conf.include
    assert ingest_pipeline_tick()["status"] == "ready"
