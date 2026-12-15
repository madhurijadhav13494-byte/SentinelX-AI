from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext, utc_now
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record
from app.core.validation import sanitize_text
from app.database import get_db
from app.incidents.correlation import record_incident_history
from app.incidents.models import IncidentRootCause, SecurityIncident

status_router = APIRouter()

IncidentWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]

IncidentStatusLiteral = Literal[
    "open",
    "investigating",
    "in_progress",
    "contained",
    "resolved",
    "closed",
]

ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "open": {"investigating", "in_progress", "contained", "resolved", "closed"},
    "investigating": {"open", "in_progress", "contained", "resolved", "closed"},
    "in_progress": {"open", "investigating", "contained", "resolved", "closed"},
    "contained": {"investigating", "in_progress", "resolved", "closed"},
    "resolved": {"investigating", "in_progress", "closed"},
    "closed": {"investigating", "in_progress"},
}


class IncidentStatusUpdateRequest(BaseModel):
    """Request payload for transitioning an incident's lifecycle status."""

    status: IncidentStatusLiteral
    reason: str | None = Field(default=None, max_length=1000)
    root_cause_summary: str | None = Field(default=None, max_length=4000)
    root_cause_category: str | None = Field(default=None, max_length=128)
    remediation_steps: str | None = Field(default=None, max_length=4000)


class IncidentStatusUpdateResponse(BaseModel):
    """Response returned after a lifecycle status transition."""

    id: uuid.UUID
    incident_number: str
    previous_status: str
    status: str
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    updated_at: datetime


@status_router.patch("/{incident_id}/status", response_model=IncidentStatusUpdateResponse)
def update_incident_status(
    incident_id: uuid.UUID,
    payload: IncidentStatusUpdateRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentStatusUpdateResponse:
    """Transition an incident's lifecycle status and record history & audit trail."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )

    previous_status = incident.status
    target_status = payload.status
    if target_status == previous_status:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Incident is already in '{target_status}' status",
        )

    allowed = ALLOWED_STATUS_TRANSITIONS.get(previous_status, set())
    if target_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status transition from '{previous_status}' to '{target_status}'",
        )

    now = utc_now()
    incident.status = target_status
    incident.updated_at = now
    if target_status == "resolved":
        if incident.resolved_at is None:
            incident.resolved_at = now
    elif target_status == "closed":
        if incident.resolved_at is None:
            incident.resolved_at = now
        if incident.closed_at is None:
            incident.closed_at = now
    elif target_status in ("open", "investigating", "in_progress"):
        incident.closed_at = None

    clean_reason = (
        sanitize_text(payload.reason, max_length=1000, escape_html=False)
        if payload.reason
        else None
    )

    if payload.root_cause_summary:
        clean_rca_summary = sanitize_text(payload.root_cause_summary, max_length=4000, escape_html=False)
        clean_category = (
            sanitize_text(payload.root_cause_category, max_length=128, escape_html=False)
            if payload.root_cause_category
            else "unspecified"
        )
        clean_remediation = (
            sanitize_text(payload.remediation_steps, max_length=4000, escape_html=False)
            if payload.remediation_steps
            else None
        )
        existing_rca = db.execute(
            select(IncidentRootCause).where(IncidentRootCause.incident_id == incident.id)
        ).scalar_one_or_none()
        if existing_rca is None:
            db.add(
                IncidentRootCause(
                    organization_id=context.organization_id,
                    incident_id=incident.id,
                    author_id=context.user_id,
                    root_cause_category=clean_category,
                    summary=clean_rca_summary,
                    remediation_steps=clean_remediation,
                )
            )
        else:
            existing_rca.root_cause_category = clean_category
            existing_rca.summary = clean_rca_summary
            if clean_remediation is not None:
                existing_rca.remediation_steps = clean_remediation
            existing_rca.author_id = context.user_id
            existing_rca.updated_at = now

    summary = f"Status changed from {previous_status} to {target_status}"
    if clean_reason:
        summary = f"{summary}: {clean_reason}"

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.status_changed",
        from_status=previous_status,
        to_status=target_status,
        summary=summary,
        details={
            "previous_status": previous_status,
            "new_status": target_status,
            "reason": clean_reason,
        },
    )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.status_updated",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "incident_number": incident.incident_number,
            "from_status": previous_status,
            "to_status": target_status,
            "reason": clean_reason,
        },
    )

    db.commit()
    db.refresh(incident)

    return IncidentStatusUpdateResponse(
        id=incident.id,
        incident_number=incident.incident_number,
        previous_status=previous_status,
        status=incident.status,
        resolved_at=incident.resolved_at,
        closed_at=incident.closed_at,
        updated_at=incident.updated_at,
    )
