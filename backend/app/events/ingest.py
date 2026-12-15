from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.database import get_db
from app.events.stream import event_broadcaster
from app.workers.kafka_consumer import process_streaming_event

ingest_router = APIRouter()

EventWriteContext = Annotated[TenantContext, Depends(require_permissions("events:write"))]


class EventIngestResponse(BaseModel):
    """Response returned by POST /api/v1/events/ingest."""

    status: str
    processed_count: int
    quarantined_count: int
    duplicate_count: int
    results: list[dict[str, Any]]


@ingest_router.post(
    "/ingest",
    response_model=EventIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def ingest_events(
    context: EventWriteContext,
    db: Annotated[Session, Depends(get_db)],
    payload: Annotated[dict[str, Any] | list[dict[str, Any]], Body()],
) -> EventIngestResponse:
    """Ingest one or more security events, normalizing valid events and quarantining malformed ones."""
    is_batch = isinstance(payload, list) or (isinstance(payload, dict) and isinstance(payload.get("events"), list))
    if isinstance(payload, list):
        items: list[Any] = payload
    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
        items = payload["events"]
    else:
        items = [payload]

    results: list[dict[str, Any]] = []
    processed_count = 0
    quarantined_count = 0
    duplicate_count = 0

    for item in items:
        res = process_streaming_event(
            db,
            organization_id=context.organization_id,
            raw_event=item,
        )
        results.append(res)
        if res["status"] == "processed":
            processed_count += 1
        elif res["status"] == "quarantined":
            quarantined_count += 1
        elif res["status"] == "duplicate":
            duplicate_count += 1

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="events.ingested",
        resource_type="security_event",
        resource_id=results[0].get("id") if results else None,
        outcome="success" if quarantined_count == 0 else "partial",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "processed_count": processed_count,
            "quarantined_count": quarantined_count,
            "duplicate_count": duplicate_count,
        },
    )
    db.commit()

    if processed_count > 0 or quarantined_count > 0:
        alerts_created = sum(int(item.get("alerts_created", 0)) for item in results)
        event_broadcaster.broadcast_sync(
            context.organization_id,
            {
                "type": "events_ingested",
                "processed_count": processed_count,
                "quarantined_count": quarantined_count,
                "duplicate_count": duplicate_count,
                "alerts_created": alerts_created,
            },
        )

    if is_batch:
        overall_status = "batch_accepted"
    elif quarantined_count > 0:
        overall_status = "quarantined"
    elif duplicate_count > 0:
        overall_status = "duplicate"
    else:
        overall_status = "accepted"

    return EventIngestResponse(
        status=overall_status,
        processed_count=processed_count,
        quarantined_count=quarantined_count,
        duplicate_count=duplicate_count,
        results=results,
    )
