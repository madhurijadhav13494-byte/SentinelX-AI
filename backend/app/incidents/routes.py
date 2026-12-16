from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.audit.models import AuditLog
from app.auth.models import OrganizationMember, Role, TenantContext, User
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import sanitize_text
from app.database import get_db
from app.detection.alerts import SecurityAlert
from app.events.models import SecurityEvent
from app.incidents.correlation import (
    assign_incident_to_user,
    correlate_alerts_to_incident,
    generate_incident_number,
    link_events_to_incident,
    priority_for_severity,
    record_incident_history,
    select_analyst_for_assignment,
)
from app.incidents.evidence import (
    IncidentEvidenceResponse,
    IncidentNoteResponse,
    IncidentRcaResponse,
    evidence_router,
)
from app.incidents.models import (
    IncidentAssignment,
    IncidentComment,
    IncidentEvent,
    IncidentEvidence,
    IncidentHistory,
    IncidentRootCause,
    SecurityIncident,
)
from app.incidents.status import status_router
from app.notifications.service import dispatch_notification_workflow

incidents_router = APIRouter(prefix="/incidents", tags=["incidents"])

IncidentReadContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]
IncidentWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]


class IncidentAnalystResponse(BaseModel):
    """Active organization member eligible for incident assignment."""

    user_id: uuid.UUID
    email: str
    full_name: str
    role: str


class IncidentCreateRequest(BaseModel):
    """Request payload for manually creating a security incident."""

    title: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    priority: Literal["p1", "p2", "p3", "p4"] | None = None
    source: str = Field(default="manual", min_length=1, max_length=64)
    event_ids: list[uuid.UUID] = Field(default_factory=list)
    alert_ids: list[uuid.UUID] = Field(default_factory=list)
    assignee_id: uuid.UUID | None = None


class IncidentCorrelateRequest(BaseModel):
    """Optional parameters for correlating open alerts into incidents."""

    alert_ids: list[uuid.UUID] = Field(default_factory=list)
    correlation_window_minutes: int = Field(default=60, ge=1, le=1440)
    min_alerts_to_correlate: int = Field(default=2, ge=1, le=20)


class IncidentAssignRequest(BaseModel):
    """Request payload for assigning an incident to a team member."""

    assignee_id: uuid.UUID
    role: str = Field(default="responder", min_length=1, max_length=64)


class IncidentAssigneeSummary(BaseModel):
    """Active or historical assignee summary."""

    id: uuid.UUID
    assignee_id: uuid.UUID
    assignee_email: str | None = None
    assignee_name: str | None = None
    role: str
    is_active: bool
    assigned_at: datetime
    unassigned_at: datetime | None = None


class IncidentLinkedEventResponse(BaseModel):
    """Linked security event summary."""

    link_id: uuid.UUID
    event_id: uuid.UUID
    event_type: str | None = None
    severity: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    occurred_at: datetime | None = None
    notes: str | None = None
    linked_at: datetime


class IncidentHistoryEntryResponse(BaseModel):
    """Serialized incident history entry."""

    id: uuid.UUID
    actor_id: uuid.UUID | None = None
    actor_email: str | None = None
    event_type: str
    from_status: str | None = None
    to_status: str | None = None
    summary: str
    details_json: dict[str, Any]
    created_at: datetime


class IncidentAuditSummaryResponse(BaseModel):
    """Serialized audit log record associated with an incident."""

    id: uuid.UUID
    action: str
    outcome: str
    actor_email: str | None = None
    actor_role: str | None = None
    sequence_number: int
    record_hash: str
    created_at: datetime


class IncidentTimelineItemResponse(BaseModel):
    """Unified chronological timeline entry for an incident."""

    timestamp: datetime
    kind: str
    title: str
    description: str
    actor_email: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentSummaryResponse(BaseModel):
    """Summary representation of a security incident for queue listings."""

    id: uuid.UUID
    organization_id: uuid.UUID
    incident_number: str
    title: str
    description: str | None = None
    severity: str
    status: str
    priority: str
    source: str
    linked_event_count: int
    note_count: int
    evidence_count: int
    active_assignee: IncidentAssigneeSummary | None = None
    detected_at: datetime
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(IncidentSummaryResponse):
    """Detailed incident response with linked events, timeline, evidence, RCA, and audit records."""

    events: list[IncidentLinkedEventResponse]
    assignments: list[IncidentAssigneeSummary]
    notes: list[IncidentNoteResponse]
    evidence: list[IncidentEvidenceResponse]
    root_cause: IncidentRcaResponse | None = None
    history: list[IncidentHistoryEntryResponse]
    timeline: list[IncidentTimelineItemResponse]
    audit_logs: list[IncidentAuditSummaryResponse]


def _user_map(db: Session, user_ids: set[uuid.UUID]) -> dict[uuid.UUID, User]:
    if not user_ids:
        return {}
    users = db.execute(select(User).where(User.id.in_(user_ids))).scalars().all()
    return {u.id: u for u in users}


def _serialize_assignment(assignment: IncidentAssignment, users: dict[uuid.UUID, User]) -> IncidentAssigneeSummary:
    user = users.get(assignment.assignee_id)
    return IncidentAssigneeSummary(
        id=assignment.id,
        assignee_id=assignment.assignee_id,
        assignee_email=user.email if user else None,
        assignee_name=user.full_name if user else None,
        role=assignment.role,
        is_active=assignment.is_active,
        assigned_at=assignment.assigned_at,
        unassigned_at=assignment.unassigned_at,
    )


def _serialize_incident_summary(db: Session, incident: SecurityIncident) -> IncidentSummaryResponse:
    event_links = db.execute(
        select(IncidentEvent).where(IncidentEvent.incident_id == incident.id)
    ).scalars().all()
    notes = db.execute(
        select(IncidentComment).where(IncidentComment.incident_id == incident.id)
    ).scalars().all()
    evidence = db.execute(
        select(IncidentEvidence).where(IncidentEvidence.incident_id == incident.id)
    ).scalars().all()
    active_assignment = db.execute(
        select(IncidentAssignment)
        .where(
            IncidentAssignment.incident_id == incident.id,
            IncidentAssignment.is_active.is_(True),
        )
        .order_by(IncidentAssignment.assigned_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    users = _user_map(
        db,
        {active_assignment.assignee_id} if active_assignment is not None else set(),
    )
    active_summary = (
        _serialize_assignment(active_assignment, users) if active_assignment is not None else None
    )

    return IncidentSummaryResponse(
        id=incident.id,
        organization_id=incident.organization_id,
        incident_number=incident.incident_number,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        priority=incident.priority,
        source=incident.source,
        linked_event_count=len(event_links),
        note_count=len(notes),
        evidence_count=len(evidence),
        active_assignee=active_summary,
        detected_at=incident.detected_at,
        resolved_at=incident.resolved_at,
        closed_at=incident.closed_at,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
    )


def _serialize_incident_detail(db: Session, incident: SecurityIncident) -> IncidentDetailResponse:
    event_links = db.execute(
        select(IncidentEvent)
        .where(IncidentEvent.incident_id == incident.id)
        .order_by(IncidentEvent.linked_at.asc())
    ).scalars().all()
    assignments = db.execute(
        select(IncidentAssignment)
        .where(IncidentAssignment.incident_id == incident.id)
        .order_by(IncidentAssignment.assigned_at.desc())
    ).scalars().all()
    notes = db.execute(
        select(IncidentComment)
        .where(IncidentComment.incident_id == incident.id)
        .order_by(IncidentComment.created_at.asc())
    ).scalars().all()
    evidence_items = db.execute(
        select(IncidentEvidence)
        .where(IncidentEvidence.incident_id == incident.id)
        .order_by(IncidentEvidence.collected_at.asc())
    ).scalars().all()
    history_entries = db.execute(
        select(IncidentHistory)
        .where(IncidentHistory.incident_id == incident.id)
        .order_by(IncidentHistory.created_at.asc())
    ).scalars().all()
    rca = db.execute(
        select(IncidentRootCause).where(IncidentRootCause.incident_id == incident.id)
    ).scalar_one_or_none()
    audit_rows = db.execute(
        scope_query_to_tenant(
            select(AuditLog).where(
                AuditLog.resource_type == "incident",
                AuditLog.resource_id == str(incident.id),
            ),
            AuditLog,
            incident.organization_id,
        ).order_by(AuditLog.sequence_number.asc())
    ).scalars().all()

    user_ids: set[uuid.UUID] = set()
    for a in assignments:
        user_ids.add(a.assignee_id)
    for n in notes:
        if n.author_id:
            user_ids.add(n.author_id)
    for h in history_entries:
        if h.actor_id:
            user_ids.add(h.actor_id)
    users = _user_map(db, user_ids)

    event_ids = [link.event_id for link in event_links]
    events_by_id: dict[uuid.UUID, SecurityEvent] = {}
    if event_ids:
        ev_rows = db.execute(select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))).scalars().all()
        events_by_id = {e.id: e for e in ev_rows}

    serialized_events: list[IncidentLinkedEventResponse] = []
    for link in event_links:
        ev = events_by_id.get(link.event_id)
        serialized_events.append(
            IncidentLinkedEventResponse(
                link_id=link.id,
                event_id=link.event_id,
                event_type=ev.event_type if ev else None,
                severity=ev.severity if ev else None,
                source_ip=ev.source_ip if ev else None,
                destination_ip=ev.destination_ip if ev else None,
                occurred_at=ev.occurred_at if ev else None,
                notes=link.notes,
                linked_at=link.linked_at,
            )
        )

    serialized_assignments = [_serialize_assignment(a, users) for a in assignments]
    active_assignee = next((a for a in serialized_assignments if a.is_active), None)

    serialized_notes = [
        IncidentNoteResponse(
            id=n.id,
            incident_id=n.incident_id,
            author_id=n.author_id,
            body=n.body,
            is_internal=n.is_internal,
            created_at=n.created_at,
        )
        for n in notes
    ]

    serialized_evidence = [
        IncidentEvidenceResponse(
            id=item.id,
            incident_id=item.incident_id,
            collected_by_id=item.collected_by_id,
            evidence_type=item.evidence_type,
            title=item.title,
            storage_uri=item.storage_uri,
            sha256_hash=item.sha256_hash,
            metadata_json=item.metadata_json or {},
            collected_at=item.collected_at,
            created_at=item.created_at,
        )
        for item in evidence_items
    ]

    serialized_history = [
        IncidentHistoryEntryResponse(
            id=h.id,
            actor_id=h.actor_id,
            actor_email=users[h.actor_id].email if h.actor_id and h.actor_id in users else None,
            event_type=h.event_type,
            from_status=h.from_status,
            to_status=h.to_status,
            summary=h.summary,
            details_json=h.details_json or {},
            created_at=h.created_at,
        )
        for h in history_entries
    ]

    serialized_rca = (
        IncidentRcaResponse(
            id=rca.id,
            incident_id=rca.incident_id,
            author_id=rca.author_id,
            root_cause_category=rca.root_cause_category,
            summary=rca.summary,
            impact_assessment=rca.impact_assessment,
            remediation_steps=rca.remediation_steps,
            preventive_actions=rca.preventive_actions,
            created_at=rca.created_at,
            updated_at=rca.updated_at,
        )
        if rca is not None
        else None
    )

    serialized_audit = [
        IncidentAuditSummaryResponse(
            id=row.id,
            action=row.action,
            outcome=row.outcome,
            actor_email=row.actor_email,
            actor_role=row.actor_role,
            sequence_number=row.sequence_number,
            record_hash=row.record_hash,
            created_at=row.created_at,
        )
        for row in audit_rows
    ]

    timeline: list[IncidentTimelineItemResponse] = []
    for h in serialized_history:
        timeline.append(
            IncidentTimelineItemResponse(
                timestamp=h.created_at,
                kind=h.event_type,
                title=h.event_type.replace("incident.", "").replace("_", " ").title(),
                description=h.summary,
                actor_email=h.actor_email,
                metadata=h.details_json,
            )
        )
    for ev in serialized_events:
        if ev.occurred_at is not None:
            timeline.append(
                IncidentTimelineItemResponse(
                    timestamp=ev.occurred_at,
                    kind="source_event",
                    title=f"Source Event: {ev.event_type or 'event'}",
                    description=(
                        f"Severity {ev.severity or 'unknown'}"
                        + (f" from {ev.source_ip}" if ev.source_ip else "")
                    ),
                    metadata={"event_id": str(ev.event_id), "source_ip": ev.source_ip},
                )
            )
    timeline.sort(
        key=lambda item: (
            item.timestamp.replace(tzinfo=UTC)
            if item.timestamp.tzinfo is None
            else item.timestamp.astimezone(UTC)
        )
    )

    return IncidentDetailResponse(
        id=incident.id,
        organization_id=incident.organization_id,
        incident_number=incident.incident_number,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        priority=incident.priority,
        source=incident.source,
        linked_event_count=len(serialized_events),
        note_count=len(serialized_notes),
        evidence_count=len(serialized_evidence),
        active_assignee=active_assignee,
        detected_at=incident.detected_at,
        resolved_at=incident.resolved_at,
        closed_at=incident.closed_at,
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        events=serialized_events,
        assignments=serialized_assignments,
        notes=serialized_notes,
        evidence=serialized_evidence,
        root_cause=serialized_rca,
        history=serialized_history,
        timeline=timeline,
        audit_logs=serialized_audit,
    )


@incidents_router.get("/analysts", response_model=list[IncidentAnalystResponse])
def list_incident_analysts(
    context: IncidentReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[IncidentAnalystResponse]:
    """List active members of the caller's organization eligible for incident assignment."""
    rows = db.execute(
        select(OrganizationMember, Role, User)
        .join(Role, Role.id == OrganizationMember.role_id)
        .join(User, User.id == OrganizationMember.user_id)
        .where(
            OrganizationMember.organization_id == context.organization_id,
            OrganizationMember.is_active.is_(True),
            User.is_active.is_(True),
        )
        .order_by(User.full_name.asc())
    ).all()
    return [
        IncidentAnalystResponse(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=role.name,
        )
        for _member, role, user in rows
    ]


@incidents_router.post(
    "",
    response_model=IncidentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    payload: IncidentCreateRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentDetailResponse:
    """Create a security incident manually with prioritization, assignment, and event linkage."""
    clean_title = sanitize_text(payload.title, max_length=255, escape_html=False)
    clean_desc = (
        sanitize_text(payload.description, max_length=4000, escape_html=False)
        if payload.description
        else None
    )
    clean_source = sanitize_text(payload.source, max_length=64, escape_html=False)
    computed_priority = payload.priority or priority_for_severity(payload.severity)

    resolved_event_ids: list[uuid.UUID] = []
    for event_id in payload.event_ids:
        event = get_tenant_scoped_record(
            db,
            SecurityEvent,
            event_id,
            context,
            resource_name="security_event",
        )
        resolved_event_ids.append(event.id)

    for alert_id in payload.alert_ids:
        alert = get_tenant_scoped_record(
            db,
            SecurityAlert,
            alert_id,
            context,
            resource_name="security_alert",
        )
        if alert.event_id is not None:
            resolved_event_ids.append(alert.event_id)

    assignee = select_analyst_for_assignment(
        db,
        context.organization_id,
        preferred_user_id=payload.assignee_id,
    )
    if payload.assignee_id is not None and assignee is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assignee is not an active member of this organization",
        )

    incident = SecurityIncident(
        organization_id=context.organization_id,
        incident_number=generate_incident_number(db, context.organization_id),
        title=clean_title,
        description=clean_desc,
        severity=payload.severity,
        status="open",
        priority=computed_priority,
        source=clean_source,
        created_by_id=context.user_id,
    )
    db.add(incident)
    db.flush()

    linked = link_events_to_incident(
        db,
        organization_id=context.organization_id,
        incident=incident,
        event_ids=resolved_event_ids,
        linked_by_id=context.user_id,
        notes="Linked on incident creation",
    )

    if assignee is not None:
        assign_incident_to_user(
            db,
            incident=incident,
            assignee=assignee,
            assigned_by_id=context.user_id,
            role="responder",
        )

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.created",
        to_status="open",
        summary=(
            f"Incident {incident.incident_number} created manually by {context.email}"
            + (f" and assigned to {assignee.email}" if assignee else "")
        ),
        details={
            "priority": computed_priority,
            "severity": payload.severity,
            "linked_event_ids": [str(link.event_id) for link in linked],
            "assignee_id": str(assignee.id) if assignee else None,
        },
    )

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.created",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "incident_number": incident.incident_number,
            "priority": computed_priority,
            "severity": payload.severity,
            "linked_event_count": len(linked),
            "assignee_id": str(assignee.id) if assignee else None,
        },
    )

    if payload.severity in {"critical", "high"}:
        dispatch_notification_workflow(
            db,
            organization_id=context.organization_id,
            workflow_type="critical_incident_alert",
            trigger_event="incident.critical",
            resource_type="incident",
            resource_id=str(incident.id),
            title=f"{payload.severity.upper()} Incident: {incident.incident_number}",
            message=f"{incident.title} ({incident.incident_number}) created with {payload.severity} severity.",
            severity=payload.severity,
            recipient_user_id=assignee.id if assignee else context.user_id,
            recipient_emails=[assignee.email] if assignee else [context.email],
            details={"incident_number": incident.incident_number, "priority": computed_priority},
            require_matching_rule=True,
        )
    if assignee is not None:
        dispatch_notification_workflow(
            db,
            organization_id=context.organization_id,
            workflow_type="incident_assignment",
            trigger_event="incident.assigned",
            resource_type="incident",
            resource_id=str(incident.id),
            title=f"Incident Assigned: {incident.incident_number}",
            message=f"You have been assigned to incident {incident.incident_number}: {incident.title}.",
            severity=payload.severity,
            recipient_user_id=assignee.id,
            recipient_emails=[assignee.email],
            details={"incident_number": incident.incident_number, "assignee_email": assignee.email},
            require_matching_rule=True,
        )

    db.commit()
    db.refresh(incident)
    return _serialize_incident_detail(db, incident)


@incidents_router.post("/correlate", response_model=list[IncidentSummaryResponse])
def correlate_incidents_from_alerts(
    payload: IncidentCorrelateRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[IncidentSummaryResponse]:
    """Correlate open alerts into prioritized, assigned incidents."""
    if payload.alert_ids:
        alerts = [
            get_tenant_scoped_record(db, SecurityAlert, aid, context, resource_name="security_alert")
            for aid in payload.alert_ids
        ]
    else:
        alerts = list(
            db.execute(
                scope_query_to_tenant(
                    select(SecurityAlert).where(SecurityAlert.status.in_(["open", "acknowledged"])),
                    SecurityAlert,
                    context.organization_id,
                ).order_by(SecurityAlert.detected_at.desc())
            )
            .scalars()
            .all()
        )

    incident = correlate_alerts_to_incident(
        db,
        organization_id=context.organization_id,
        alerts=alerts,
        correlation_window_minutes=payload.correlation_window_minutes,
        min_alerts_to_correlate=payload.min_alerts_to_correlate,
        actor_user_id=context.user_id,
    )
    db.commit()
    if incident is None:
        return []
    return [_serialize_incident_summary(db, incident)]


@incidents_router.get("", response_model=list[IncidentSummaryResponse])
def list_incidents(
    context: IncidentReadContext,
    db: Annotated[Session, Depends(get_db)],
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[IncidentSummaryResponse]:
    """List incidents scoped to the caller's tenant organization."""
    stmt = scope_query_to_tenant(
        select(SecurityIncident),
        SecurityIncident,
        context.organization_id,
    )
    if status_filter:
        stmt = stmt.where(SecurityIncident.status == status_filter.strip().lower())
    if severity:
        stmt = stmt.where(SecurityIncident.severity == severity.strip().lower())
    if priority:
        stmt = stmt.where(SecurityIncident.priority == priority.strip().lower())
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityIncident.incident_number.ilike(pattern),
                SecurityIncident.title.ilike(pattern),
                SecurityIncident.description.ilike(pattern),
            )
        )

    rows = (
        db.execute(
            stmt.order_by(SecurityIncident.created_at.desc()).offset(offset).limit(limit)
        )
        .scalars()
        .all()
    )
    return [_serialize_incident_summary(db, row) for row in rows]


@incidents_router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident_detail(
    incident_id: uuid.UUID,
    context: IncidentReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentDetailResponse:
    """Return full incident details with timeline, evidence, RCA, and audit history."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    return _serialize_incident_detail(db, incident)


@incidents_router.post("/{incident_id}/assign", response_model=IncidentAssigneeSummary)
def assign_incident(
    incident_id: uuid.UUID,
    payload: IncidentAssignRequest,
    context: IncidentWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> IncidentAssigneeSummary:
    """Assign or reassign an incident to an active member of the organization."""
    incident = get_tenant_scoped_record(
        db,
        SecurityIncident,
        incident_id,
        context,
        resource_name="incident",
    )
    assignee = select_analyst_for_assignment(
        db,
        context.organization_id,
        preferred_user_id=payload.assignee_id,
    )
    if assignee is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assignee is not an active member of this organization",
        )

    clean_role = sanitize_text(payload.role, max_length=64, escape_html=False)
    assignment = assign_incident_to_user(
        db,
        incident=incident,
        assignee=assignee,
        assigned_by_id=context.user_id,
        role=clean_role,
    )

    record_incident_history(
        db,
        organization_id=context.organization_id,
        incident_id=incident.id,
        actor_id=context.user_id,
        event_type="incident.assigned",
        summary=f"Incident assigned to {assignee.email} ({clean_role})",
        details={"assignee_id": str(assignee.id), "assignee_email": assignee.email, "role": clean_role},
    )
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="incident.assigned",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "incident_number": incident.incident_number,
            "assignee_id": str(assignee.id),
            "assignee_email": assignee.email,
        },
    )
    dispatch_notification_workflow(
        db,
        organization_id=context.organization_id,
        workflow_type="incident_assignment",
        trigger_event="incident.assigned",
        resource_type="incident",
        resource_id=str(incident.id),
        title=f"Incident Assigned: {incident.incident_number}",
        message=f"Incident {incident.incident_number} ({incident.title}) assigned to {assignee.email} ({clean_role}).",
        severity=incident.severity,
        recipient_user_id=assignee.id,
        recipient_emails=[assignee.email],
        details={"incident_number": incident.incident_number, "assignee_email": assignee.email, "role": clean_role},
        require_matching_rule=True,
    )
    db.commit()
    db.refresh(assignment)
    return _serialize_assignment(assignment, {assignee.id: assignee})


incidents_router.include_router(status_router)
incidents_router.include_router(evidence_router)
