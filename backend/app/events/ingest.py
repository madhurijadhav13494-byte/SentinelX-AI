from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Body, Depends, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.events.models import EventSource, SecurityEvent
from app.workers.kafka_consumer import process_streaming_event

events_router = APIRouter(prefix="/events", tags=["events"])

EventReadContext = Annotated[TenantContext, Depends(require_permissions("events:read"))]
EventWriteContext = Annotated[TenantContext, Depends(require_permissions("events:write"))]


class EventIngestResponse(BaseModel):
    """Response returned by POST /api/v1/events/ingest."""

    status: str
    processed_count: int
    quarantined_count: int
    duplicate_count: int
    results: list[dict[str, Any]]


class EventSourceResponse(BaseModel):
    """Serialized event ingestion source."""

    id: uuid.UUID
    name: str
    source_type: str
    status: str
    is_enabled: bool
    last_ingested_at: datetime | None = None


class SecurityEventResponse(BaseModel):
    """Serialized security event with normalized format and quarantine metadata."""

    id: uuid.UUID
    organization_id: uuid.UUID
    source_id: uuid.UUID | None = None
    source_name: str | None = None
    source_type: str | None = None
    asset_id: uuid.UUID | None = None
    external_event_id: str | None = None
    event_type: str
    severity: str
    source_ip: str | None = None
    destination_ip: str | None = None
    quarantine_status: str
    quarantine_reason: str | None = None
    quarantined_at: datetime | None = None
    occurred_at: datetime
    ingested_at: datetime
    normalized_payload: dict[str, Any]
    raw_payload: dict[str, Any]


def _serialize_event(event: SecurityEvent) -> SecurityEventResponse:
    norm = event.normalized_payload or {}
    source_name = norm.get("source") or (event.source.name if event.source else None)
    source_type = norm.get("source_type") or (event.source.source_type if event.source else None)
    return SecurityEventResponse(
        id=event.id,
        organization_id=event.organization_id,
        source_id=event.source_id,
        source_name=source_name,
        source_type=source_type,
        asset_id=event.asset_id,
        external_event_id=event.external_event_id,
        event_type=event.event_type,
        severity=event.severity,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        quarantine_status=event.quarantine_status,
        quarantine_reason=event.quarantine_reason,
        quarantined_at=event.quarantined_at,
        occurred_at=event.occurred_at,
        ingested_at=event.ingested_at,
        normalized_payload=norm,
        raw_payload=event.raw_payload or {},
    )


@events_router.post(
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


@events_router.get("", response_model=list[SecurityEventResponse])
def list_events(
    context: EventReadContext,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    quarantine_status: str | None = Query(default=None),
    asset_id: Annotated[uuid.UUID | None, Query()] = None,
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[SecurityEventResponse]:
    """List tenant-scoped security events ordered chronologically by occurrence time."""
    stmt = scope_query_to_tenant(select(SecurityEvent), SecurityEvent, context.organization_id)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.strip().lower())
    if quarantine_status and quarantine_status.strip().lower() != "all":
        stmt = stmt.where(SecurityEvent.quarantine_status == quarantine_status.strip().lower())
    if asset_id is not None:
        stmt = stmt.where(SecurityEvent.asset_id == asset_id)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(SecurityEvent.event_type.ilike(pattern) | SecurityEvent.source_ip.ilike(pattern))

    stmt = stmt.order_by(SecurityEvent.occurred_at.desc()).offset(offset).limit(limit)
    events = db.execute(stmt).scalars().all()
    serialized = [_serialize_event(evt) for evt in events]
    if source_type:
        target = source_type.strip().lower()
        serialized = [item for item in serialized if (item.source_type or "").lower() == target]
    return serialized


@events_router.get("/sources", response_model=list[EventSourceResponse])
def list_event_sources(
    context: EventReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[EventSourceResponse]:
    """List telemetry and log sources registered for the current tenant."""
    stmt = scope_query_to_tenant(select(EventSource), EventSource, context.organization_id).order_by(
        EventSource.name.asc()
    )
    sources = db.execute(stmt).scalars().all()
    return [
        EventSourceResponse(
            id=src.id,
            name=src.name,
            source_type=src.source_type,
            status=src.status,
            is_enabled=src.is_enabled,
            last_ingested_at=src.last_ingested_at,
        )
        for src in sources
    ]


@events_router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: uuid.UUID,
    context: EventReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityEventResponse:
    """Retrieve a single security event by ID within the caller's tenant."""
    event = get_tenant_scoped_record(db, SecurityEvent, event_id, context, resource_name="security_event")
    return _serialize_event(event)
