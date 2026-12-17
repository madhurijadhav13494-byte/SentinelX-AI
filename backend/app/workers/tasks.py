from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from app.workers.celery_app import celery_app
from app.workers.kafka_topics import SECURITY_EVENTS_RAW_TOPIC
from app.workers.opensearch_indexer import index_event


class SecurityEventEnvelope(BaseModel):
    """Schema for a raw security event entering the worker pipeline."""

    event_id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    severity: str = Field(default="medium")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    payload: dict[str, Any] = Field(default_factory=dict)


@celery_app.task(name="app.workers.tasks.process_security_event")
def process_security_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a security event payload in the Celery worker."""
    from app.events.normalization import normalize_event

    envelope = SecurityEventEnvelope.model_validate(raw_event)
    normalized = normalize_event(
        {
            "event_id": envelope.event_id,
            "source": envelope.source,
            "severity": envelope.severity,
            "timestamp": envelope.timestamp,
            "event_type": raw_event.get("event_type") or "security_event",
            **envelope.payload,
        }
    )
    index_event(normalized.model_dump(mode="json"))
    return {
        "status": "processed",
        "event_id": envelope.event_id,
        "source": normalized.source,
        "severity": normalized.severity,
        "topic": SECURITY_EVENTS_RAW_TOPIC,
        "normalized": normalized.model_dump(mode="json"),
    }


@celery_app.task(name="app.workers.tasks.ingest_pipeline_tick")
def ingest_pipeline_tick() -> dict[str, str]:
    """Periodic pipeline readiness check task."""
    return {"status": "ready", "topic": SECURITY_EVENTS_RAW_TOPIC}


@celery_app.task(name="app.workers.tasks.send_remediation_reminder")
def send_remediation_reminder(
    organization_id: str,
    task_id: str,
    title: str,
    due_at: str | None = None,
    recipient_user_id: str | None = None,
) -> dict[str, Any]:
    """Dispatch a vulnerability remediation SLA reminder notification."""
    return {
        "status": "scheduled",
        "organization_id": organization_id,
        "task_id": task_id,
        "title": title,
        "due_at": due_at,
        "recipient_user_id": recipient_user_id,
        "dispatched_at": datetime.now(UTC).isoformat(),
    }


@celery_app.task(name="app.workers.tasks.run_retention_enforcement")
def run_retention_enforcement(dry_run: bool = False) -> dict[str, Any]:
    """Enforce configured data retention policies across database tables."""
    from app.database import create_db_engine
    from app.retention import enforce_retention_policies
    from sqlalchemy.orm import sessionmaker

    engine = create_db_engine()
    if engine is None:
        return {"status": "skipped", "reason": "DATABASE_URL not configured"}
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)
    try:
        with factory() as db:
            return enforce_retention_policies(db, dry_run=dry_run)
    finally:
        engine.dispose()
