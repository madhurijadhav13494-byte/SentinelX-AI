from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import (
    ROLE_SECURITY_ADMIN,
    ROLE_SECURITY_ENGINEER,
    ROLE_SOC_ANALYST,
    ROLE_SUPER_ADMIN,
    OrganizationMember,
    Role,
    User,
    utc_now,
)
from app.detection.alerts import SEVERITY_RANK, SecurityAlert
from app.events.models import SecurityEvent
from app.incidents.models import (
    IncidentAssignment,
    IncidentEvent,
    IncidentHistory,
    SecurityIncident,
)

SEVERITY_TO_PRIORITY: dict[str, str] = {
    "critical": "p1",
    "high": "p2",
    "medium": "p3",
    "low": "p4",
    "info": "p4",
}

ROLE_ASSIGNMENT_PRIORITY: dict[str, int] = {
    ROLE_SOC_ANALYST: 0,
    ROLE_SECURITY_ADMIN: 1,
    ROLE_SUPER_ADMIN: 2,
    ROLE_SECURITY_ENGINEER: 3,
}


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def priority_for_severity(severity: str) -> str:
    """Map a normalized severity level to an incident priority (p1..p4)."""
    return SEVERITY_TO_PRIORITY.get(severity.lower(), "p3")


def generate_incident_number(db: Session, organization_id: uuid.UUID) -> str:
    """Generate a unique, sequential-style incident number within a tenant."""
    count = (
        db.execute(
            select(func.count(SecurityIncident.id)).where(
                SecurityIncident.organization_id == organization_id
            )
        ).scalar_one()
        or 0
    )
    seq = int(count) + 1
    while True:
        candidate = f"INC-{seq:05d}"
        exists = db.execute(
            select(SecurityIncident.id).where(
                SecurityIncident.organization_id == organization_id,
                SecurityIncident.incident_number == candidate,
            )
        ).scalar_one_or_none()
        if exists is None:
            return candidate
        seq += 1


def record_incident_history(
    db: Session,
    *,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    event_type: str,
    summary: str,
    actor_id: uuid.UUID | None = None,
    from_status: str | None = None,
    to_status: str | None = None,
    details: dict[str, Any] | None = None,
) -> IncidentHistory:
    """Append an incident lifecycle or investigation history entry."""
    entry = IncidentHistory(
        organization_id=organization_id,
        incident_id=incident_id,
        actor_id=actor_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        summary=summary[:512],
        details_json=details or {},
    )
    db.add(entry)
    db.flush()
    return entry


def select_analyst_for_assignment(
    db: Session,
    organization_id: uuid.UUID,
    *,
    preferred_user_id: uuid.UUID | None = None,
) -> User | None:
    """Select an active tenant member (preferring SOC Analysts with lowest active load)."""
    if preferred_user_id is not None:
        member = db.execute(
            select(OrganizationMember)
            .join(User, User.id == OrganizationMember.user_id)
            .where(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.user_id == preferred_user_id,
                OrganizationMember.is_active.is_(True),
                User.is_active.is_(True),
            )
        ).scalar_one_or_none()
        return db.get(User, preferred_user_id) if member is not None else None

    rows = db.execute(
        select(OrganizationMember, Role, User)
        .join(Role, Role.id == OrganizationMember.role_id)
        .join(User, User.id == OrganizationMember.user_id)
        .where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.is_active.is_(True),
            User.is_active.is_(True),
        )
    ).all()
    if not rows:
        return None

    active_counts_rows = db.execute(
        select(IncidentAssignment.assignee_id, func.count(IncidentAssignment.id))
        .where(
            IncidentAssignment.organization_id == organization_id,
            IncidentAssignment.is_active.is_(True),
        )
        .group_by(IncidentAssignment.assignee_id)
    ).all()
    active_counts = {user_id: int(cnt) for user_id, cnt in active_counts_rows}

    def _rank(row: tuple[OrganizationMember, Role, User]) -> tuple[int, int, str]:
        _member, role, user = row
        return (
            ROLE_ASSIGNMENT_PRIORITY.get(role.name, 99),
            active_counts.get(user.id, 0),
            user.email.lower(),
        )

    rows_sorted = sorted(rows, key=_rank)
    return rows_sorted[0][2]


def assign_incident_to_user(
    db: Session,
    *,
    incident: SecurityIncident,
    assignee: User,
    assigned_by_id: uuid.UUID | None = None,
    role: str = "responder",
) -> IncidentAssignment:
    """Assign an incident to a user, deactivating any prior active assignments."""
    now = utc_now()
    existing_active = db.execute(
        select(IncidentAssignment).where(
            IncidentAssignment.incident_id == incident.id,
            IncidentAssignment.is_active.is_(True),
        )
    ).scalars().all()
    for prev in existing_active:
        prev.is_active = False
        prev.unassigned_at = now

    assignment = IncidentAssignment(
        organization_id=incident.organization_id,
        incident_id=incident.id,
        assignee_id=assignee.id,
        assigned_by_id=assigned_by_id,
        role=role,
        is_active=True,
        assigned_at=now,
    )
    db.add(assignment)
    db.flush()
    return assignment


def link_events_to_incident(
    db: Session,
    *,
    organization_id: uuid.UUID,
    incident: SecurityIncident,
    event_ids: list[uuid.UUID],
    linked_by_id: uuid.UUID | None = None,
    notes: str | None = None,
) -> list[IncidentEvent]:
    """Link SecurityEvent IDs to an incident, skipping duplicates."""
    linked: list[IncidentEvent] = []
    for event_id in dict.fromkeys(event_ids):
        event = db.get(SecurityEvent, event_id)
        if event is None or event.organization_id != organization_id:
            continue
        existing = db.execute(
            select(IncidentEvent).where(
                IncidentEvent.incident_id == incident.id,
                IncidentEvent.event_id == event_id,
            )
        ).scalar_one_or_none()
        if existing is not None:
            continue
        link = IncidentEvent(
            organization_id=organization_id,
            incident_id=incident.id,
            event_id=event_id,
            linked_by_id=linked_by_id,
            notes=notes,
        )
        db.add(link)
        linked.append(link)
    if linked:
        db.flush()
    return linked


def _alerts_share_correlation_key(a: SecurityAlert, b: SecurityAlert) -> bool:
    if a.source_ip and b.source_ip and a.source_ip == b.source_ip:
        return True
    if a.asset_id and b.asset_id and a.asset_id == b.asset_id:
        return True
    if a.actor and b.actor and a.actor == b.actor:
        return True
    if a.technique and b.technique and a.technique == b.technique:
        return True
    return False


def correlate_alerts_to_incident(
    db: Session,
    *,
    organization_id: uuid.UUID,
    alerts: list[SecurityAlert],
    correlation_window_minutes: int = 60,
    min_alerts_to_correlate: int = 2,
    actor_user_id: uuid.UUID | None = None,
) -> SecurityIncident | None:
    """Correlate alerts into a prioritized, analyst-assigned SecurityIncident linked to source events."""
    if not alerts:
        return None

    window_start = utc_now() - timedelta(minutes=correlation_window_minutes)
    recent_alerts = db.execute(
        select(SecurityAlert)
        .where(
            SecurityAlert.organization_id == organization_id,
            SecurityAlert.status.in_(["open", "acknowledged"]),
            SecurityAlert.detected_at >= window_start,
        )
        .order_by(SecurityAlert.detected_at.desc())
    ).scalars().all()

    correlated: dict[uuid.UUID, SecurityAlert] = {a.id: a for a in alerts}
    for candidate in recent_alerts:
        if any(_alerts_share_correlation_key(seed, candidate) for seed in alerts):
            correlated[candidate.id] = candidate

    correlated_list = list(correlated.values())
    if len(correlated_list) < min_alerts_to_correlate:
        return None

    event_ids = [a.event_id for a in correlated_list if a.event_id is not None]
    highest_alert = max(
        correlated_list,
        key=lambda a: (SEVERITY_RANK.get(a.severity, 1), float(a.risk_score or 0.0)),
    )
    highest_severity = highest_alert.severity
    computed_priority = priority_for_severity(highest_severity)

    # Check if an active incident is already linked to any of these events
    existing_incident: SecurityIncident | None = None
    if event_ids:
        existing_incident = db.execute(
            select(SecurityIncident)
            .join(IncidentEvent, IncidentEvent.incident_id == SecurityIncident.id)
            .where(
                SecurityIncident.organization_id == organization_id,
                SecurityIncident.status.notin_(["resolved", "closed"]),
                IncidentEvent.event_id.in_(event_ids),
            )
            .order_by(SecurityIncident.created_at.desc())
            .limit(1)
        ).scalar_one_or_none()

    if existing_incident is not None:
        newly_linked = link_events_to_incident(
            db,
            organization_id=organization_id,
            incident=existing_incident,
            event_ids=event_ids,
            linked_by_id=actor_user_id,
            notes="Linked via alert correlation",
        )
        if SEVERITY_RANK.get(highest_severity, 1) > SEVERITY_RANK.get(existing_incident.severity, 1):
            existing_incident.severity = highest_severity
            existing_incident.priority = computed_priority
        if newly_linked:
            record_incident_history(
                db,
                organization_id=organization_id,
                incident_id=existing_incident.id,
                actor_id=actor_user_id,
                event_type="incident.correlated",
                summary=f"Correlated {len(correlated_list)} alerts; linked {len(newly_linked)} new event(s)",
                details={
                    "alert_ids": [str(a.id) for a in correlated_list],
                    "new_event_ids": [str(link.event_id) for link in newly_linked],
                },
            )
        db.flush()
        return existing_incident

    techniques = sorted({a.technique for a in correlated_list if a.technique})
    source_ips = sorted({a.source_ip for a in correlated_list if a.source_ip})
    title_parts = [f"Correlated {highest_alert.technique.replace('_', ' ').title()} Incident"]
    if source_ips:
        title_parts.append(f"({source_ips[0]})")
    title = " ".join(title_parts)[:255]

    description = (
        f"Automatically created from {len(correlated_list)} correlated security alert(s). "
        f"Techniques: {', '.join(techniques) or 'unknown'}. "
        f"Source IPs: {', '.join(source_ips) or 'n/a'}."
    )

    incident = SecurityIncident(
        organization_id=organization_id,
        incident_number=generate_incident_number(db, organization_id),
        title=title,
        description=description,
        severity=highest_severity,
        status="open",
        priority=computed_priority,
        source="correlated_alerts",
        created_by_id=actor_user_id,
        detected_at=min(_to_utc(a.detected_at) for a in correlated_list),
    )
    db.add(incident)
    db.flush()

    link_events_to_incident(
        db,
        organization_id=organization_id,
        incident=incident,
        event_ids=event_ids,
        linked_by_id=actor_user_id,
        notes="Correlated from alert stream",
    )

    assignee = select_analyst_for_assignment(db, organization_id)
    if assignee is not None:
        assign_incident_to_user(
            db,
            incident=incident,
            assignee=assignee,
            assigned_by_id=actor_user_id,
            role="responder",
        )

    record_incident_history(
        db,
        organization_id=organization_id,
        incident_id=incident.id,
        actor_id=actor_user_id,
        event_type="incident.created",
        to_status="open",
        summary=(
            f"Incident {incident.incident_number} auto-created from {len(correlated_list)} correlated alerts"
            + (f" and assigned to {assignee.email}" if assignee else "")
        ),
        details={
            "source": "correlated_alerts",
            "alert_ids": [str(a.id) for a in correlated_list],
            "event_ids": [str(eid) for eid in event_ids],
            "priority": computed_priority,
            "severity": highest_severity,
            "assignee_id": str(assignee.id) if assignee else None,
        },
    )

    record_audit_event(
        db,
        organization_id=organization_id,
        action="incident.auto_created",
        resource_type="incident",
        resource_id=str(incident.id),
        outcome="success",
        actor_user_id=actor_user_id,
        details={
            "incident_number": incident.incident_number,
            "priority": computed_priority,
            "severity": highest_severity,
            "correlated_alert_count": len(correlated_list),
            "assignee_id": str(assignee.id) if assignee else None,
        },
    )

    db.flush()
    return incident
