from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import Boolean, case, cast, func, or_, select
from sqlalchemy.orm import Session

from app.auth.rbac import get_current_context, require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.events.ingest import ingest_router
from app.events.models import EventSource, SecurityEvent
from app.events.stream import event_broadcaster

events_router = APIRouter(prefix="/events", tags=["events"])

EventReadContext = Annotated[Any, Depends(require_permissions("events:read"))]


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
    out_of_order: bool = False
    quarantine_status: str
    quarantine_reason: str | None = None
    quarantined_at: datetime | None = None
    occurred_at: datetime
    ingested_at: datetime
    normalized_payload: dict[str, Any]
    raw_payload: dict[str, Any]


def serialize_event(event: SecurityEvent) -> SecurityEventResponse:
    """Serialize a SecurityEvent ORM row into the API response schema."""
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
        out_of_order=bool(norm.get("out_of_order", False)),
        quarantine_status=event.quarantine_status,
        quarantine_reason=event.quarantine_reason,
        quarantined_at=event.quarantined_at,
        occurred_at=event.occurred_at,
        ingested_at=event.ingested_at,
        normalized_payload=norm,
        raw_payload=event.raw_payload or {},
    )


def _build_sort_expression(sort_by: str, sort_order: str):
    if sort_by == "severity":
        col = case(
            (SecurityEvent.severity == "critical", 5),
            (SecurityEvent.severity == "high", 4),
            (SecurityEvent.severity == "medium", 3),
            (SecurityEvent.severity == "low", 2),
            (SecurityEvent.severity == "info", 1),
            else_=0,
        )
    elif sort_by == "ingested_at":
        col = SecurityEvent.ingested_at
    elif sort_by == "event_type":
        col = func.lower(SecurityEvent.event_type)
    elif sort_by == "quarantine_status":
        col = SecurityEvent.quarantine_status
    elif sort_by == "created_at":
        col = SecurityEvent.created_at
    else:
        col = SecurityEvent.occurred_at

    return col.asc() if sort_order == "asc" else col.desc()


@events_router.get("", response_model=list[SecurityEventResponse])
def list_events(
    context: EventReadContext,
    db: Annotated[Session, Depends(get_db)],
    severity: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    quarantine_status: str | None = Query(default=None),
    asset_id: Annotated[uuid.UUID | None, Query()] = None,
    event_type: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    destination_ip: str | None = Query(default=None),
    out_of_order: bool | None = Query(default=None),
    start_time: Annotated[datetime | None, Query()] = None,
    end_time: Annotated[datetime | None, Query()] = None,
    search: str | None = Query(default=None),
    sort_by: Literal["occurred_at", "ingested_at", "severity", "event_type", "quarantine_status", "created_at"] = Query(
        default="occurred_at"
    ),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[SecurityEventResponse]:
    """List tenant-scoped security events with filtering, searching, and sorting."""
    stmt = scope_query_to_tenant(
        select(SecurityEvent).outerjoin(EventSource, SecurityEvent.source_id == EventSource.id),
        SecurityEvent,
        context.organization_id,
    )

    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity.strip().lower())
    if source_type:
        target_source_type = source_type.strip().lower()
        stmt = stmt.where(func.lower(EventSource.source_type) == target_source_type)
    if quarantine_status and quarantine_status.strip().lower() != "all":
        stmt = stmt.where(SecurityEvent.quarantine_status == quarantine_status.strip().lower())
    if asset_id is not None:
        stmt = stmt.where(SecurityEvent.asset_id == asset_id)
    if event_type:
        stmt = stmt.where(func.lower(SecurityEvent.event_type) == event_type.strip().lower())
    if source_ip:
        stmt = stmt.where(SecurityEvent.source_ip == source_ip.strip())
    if destination_ip:
        stmt = stmt.where(SecurityEvent.destination_ip == destination_ip.strip())
    if out_of_order is not None:
        stmt = stmt.where(cast(SecurityEvent.normalized_payload["out_of_order"].as_boolean(), Boolean) == out_of_order)
    if start_time is not None:
        stmt = stmt.where(SecurityEvent.occurred_at >= start_time)
    if end_time is not None:
        stmt = stmt.where(SecurityEvent.occurred_at <= end_time)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.event_type.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.destination_ip.ilike(pattern),
                SecurityEvent.external_event_id.ilike(pattern),
                SecurityEvent.quarantine_reason.ilike(pattern),
                EventSource.name.ilike(pattern),
            )
        )

    order_expr = _build_sort_expression(sort_by, sort_order)
    stmt = stmt.order_by(order_expr, SecurityEvent.id.desc()).offset(offset).limit(limit)
    events = db.execute(stmt).scalars().all()
    return [serialize_event(evt) for evt in events]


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


@events_router.websocket("/ws")
async def events_websocket(
    websocket: WebSocket,
    db: Annotated[Session, Depends(get_db)],
    token: str | None = Query(default=None),
) -> None:
    """Tenant-scoped WebSocket stream for real-time ingested and quarantined event updates."""
    if not token:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    try:
        context = get_current_context(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db)
    except HTTPException:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    if "events:read" not in context.permissions:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await event_broadcaster.connect(context.organization_id, websocket)
    await websocket.send_json({"type": "connected", "organization_id": str(context.organization_id)})
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        event_broadcaster.disconnect(context.organization_id, websocket)
    except Exception:
        event_broadcaster.disconnect(context.organization_id, websocket)


@events_router.get("/{event_id}", response_model=SecurityEventResponse)
def get_event(
    event_id: uuid.UUID,
    context: EventReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityEventResponse:
    """Retrieve a single security event by ID within the caller's tenant."""
    event = get_tenant_scoped_record(db, SecurityEvent, event_id, context, resource_name="security_event")
    return serialize_event(event)


events_router.include_router(ingest_router)
