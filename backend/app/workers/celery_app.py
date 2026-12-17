import os
from celery import Celery

broker_url = os.environ.get("CELERY_BROKER_URL", "redis://redis:6379/0")
result_backend = os.environ.get("CELERY_RESULT_BACKEND", "redis://redis:6379/1")

celery_app = Celery(
    "sentinelx_workers",
    broker=broker_url,
    backend=result_backend,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "system-heartbeat": {
            "task": "app.workers.celery_app.heartbeat",
            "schedule": 60.0,
        },
        "daily-retention-enforcement": {
            "task": "app.workers.tasks.run_retention_enforcement",
            "schedule": 86400.0,
        },
    },
)


@celery_app.task(name="app.workers.celery_app.heartbeat")
def heartbeat() -> dict[str, str]:
    """Periodic worker heartbeat task."""
    return {"status": "alive"}
