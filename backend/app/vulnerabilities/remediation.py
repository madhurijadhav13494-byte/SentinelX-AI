from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assets.models import Asset
from app.audit.logger import record_audit_event
from app.auth.models import OrganizationMember, TenantContext, User, utc_now
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import UnsafeInputError, reject_unsafe_input
from app.database import get_db
from app.notifications.models import GeneratedReport, Notification, NotificationWorkflowExecution
from app.vulnerabilities.models import AssetVulnerability, RemediationTask, Vulnerability

remediation_router = APIRouter(tags=["remediation"])

VulnReadContext = Annotated[TenantContext, Depends(require_permissions("assets:read"))]
VulnWriteContext = Annotated[TenantContext, Depends(require_permissions("assets:write"))]

ALLOWED_PRIORITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low"})
ALLOWED_TASK_STATUSES: frozenset[str] = frozenset({"open", "in_progress", "completed", "cancelled"})

BASE_SLA_HOURS: dict[str, int] = {
    "critical": 24,
    "high": 72,
    "medium": 168,
    "low": 720,
}


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def _clean_text(value: str, *, field_name: str, max_length: int = 255) -> str:
    try:
        return reject_unsafe_input(value, field_name=field_name)[:max_length]
    except UnsafeInputError as exc:
        raise ValueError(str(exc)) from exc


def compute_sla_policy(
    severity: str,
    asset_criticality: str,
    base_time: datetime | None = None,
) -> tuple[str, int, datetime]:
    """Compute remediation priority, SLA hours, and due timestamp from severity and asset criticality."""
    sev = severity.strip().lower()
    crit = asset_criticality.strip().lower()
    base_hours = BASE_SLA_HOURS.get(sev, 168)

    if crit == "critical":
        sla_hours = max(12, base_hours // 2)
        priority = "critical" if sev in {"critical", "high"} else "high"
    elif crit == "high":
        sla_hours = max(18, int(base_hours * 0.75))
        priority = sev if sev in ALLOWED_PRIORITIES else "medium"
    else:
        sla_hours = base_hours
        priority = sev if sev in ALLOWED_PRIORITIES else "medium"

    start = _ensure_utc(base_time) or utc_now()
    return priority, sla_hours, start + timedelta(hours=sla_hours)


def compute_sla_status(task: RemediationTask, now: datetime | None = None) -> tuple[str, float | None]:
    """Return SLA status ('completed', 'breached', 'at_risk', 'on_track') and hours remaining."""
    if task.status in {"completed", "cancelled"}:
        return "completed", 0.0

    due_at = _ensure_utc(task.due_at)
    if due_at is None:
        return "on_track", None

    current = _ensure_utc(now) or utc_now()
    remaining_seconds = (due_at - current).total_seconds()
    hours_remaining = round(remaining_seconds / 3600.0, 2)

    if remaining_seconds <= 0:
        return "breached", hours_remaining

    created_at = _ensure_utc(task.created_at) or current
    total_window = max(1.0, (due_at - created_at).total_seconds())
    if remaining_seconds <= total_window * 0.25:
        return "at_risk", hours_remaining
    return "on_track", hours_remaining


class RemediationTaskCreateRequest(BaseModel):
    """Request payload to assign a vulnerability remediation task with SLA tracking."""

    asset_vulnerability_id: uuid.UUID
    assigned_to_id: uuid.UUID | None = None
    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    priority: str | None = Field(default=None, max_length=32)
    due_at: datetime | None = None
    schedule_reminder: bool = True

    @field_validator("title")
    @classmethod
    def validate_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="title", max_length=255)

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _clean_text(value, field_name="description", max_length=4000)

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_PRIORITIES:
            raise ValueError(f"priority must be one of: {', '.join(sorted(ALLOWED_PRIORITIES))}")
        return normalized


class RemediationTaskUpdateRequest(BaseModel):
    """Request payload to update remediation task status, assignee, or SLA."""

    status: str | None = Field(default=None, max_length=32)
    assigned_to_id: uuid.UUID | None = None
    priority: str | None = Field(default=None, max_length=32)
    due_at: datetime | None = None
    description: str | None = Field(default=None, max_length=4000)

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_TASK_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(sorted(ALLOWED_TASK_STATUSES))}")
        return normalized

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if normalized not in ALLOWED_PRIORITIES:
            raise ValueError(f"priority must be one of: {', '.join(sorted(ALLOWED_PRIORITIES))}")
        return normalized


class RemediationTaskResponse(BaseModel):
    """Serialized remediation task with SLA and vulnerability context."""

    id: uuid.UUID
    organization_id: uuid.UUID
    asset_vulnerability_id: uuid.UUID
    vulnerability_id: uuid.UUID
    cve_id: str
    cvss_score: float | None = None
    severity: str
    asset_id: uuid.UUID
    asset_hostname: str
    asset_criticality: str
    assigned_to_id: uuid.UUID | None = None
    assignee_email: str | None = None
    title: str
    description: str | None = None
    priority: str
    status: str
    sla_status: str
    hours_remaining: float | None = None
    reminder_scheduled: bool = False
    due_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class RemediationReminderResponse(BaseModel):
    """Confirmation of a scheduled/sent remediation SLA reminder."""

    task_id: uuid.UUID
    notification_id: uuid.UUID
    sla_status: str
    recipient_user_id: uuid.UUID | None = None
    message: str
    scheduled_at: datetime


class VulnerabilityReportResponse(BaseModel):
    """Generated vulnerability and SLA compliance report."""

    id: uuid.UUID
    report_type: str
    title: str
    status: str
    generated_at: datetime
    summary: dict[str, Any]


def _validate_org_assignee(db: Session, organization_id: uuid.UUID, user_id: uuid.UUID) -> User:
    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == user_id,
            OrganizationMember.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if member is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assigned user is not an active member of this organization",
        )
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assigned user not found")
    return user


def _dispatch_reminder_safe(
    db: Session,
    *,
    organization_id: uuid.UUID,
    task: RemediationTask,
    cve_id: str,
    asset_hostname: str,
    sla_status: str,
) -> Notification:
    due_iso = task.due_at.isoformat() if task.due_at else "N/A"
    message = (
        f"Remediation SLA reminder ({sla_status}) for {cve_id} on {asset_hostname}: "
        f"{task.title}. Due at {due_iso}."
    )
    notif = Notification(
        organization_id=organization_id,
        recipient_user_id=task.assigned_to_id,
        channel="in_app",
        title=f"Remediation SLA Reminder: {cve_id}",
        message=message,
        severity="high" if task.priority in {"critical", "high"} else "medium",
        status="unread",
        sent_at=utc_now(),
    )
    db.add(notif)
    db.add(
        NotificationWorkflowExecution(
            organization_id=organization_id,
            workflow_type="remediation_reminder",
            trigger_event="remediation.sla_reminder",
            resource_type="remediation_task",
            resource_id=str(task.id),
            channel="in_app",
            status="delivered",
            recipients=[],
            details={"cve_id": cve_id, "asset_hostname": asset_hostname, "sla_status": sla_status},
            executed_at=utc_now(),
        )
    )
    db.flush()

    try:
        from app.workers.tasks import send_remediation_reminder

        send_remediation_reminder.apply_async(
            kwargs={
                "organization_id": str(organization_id),
                "task_id": str(task.id),
                "title": task.title,
                "due_at": due_iso,
                "recipient_user_id": str(task.assigned_to_id) if task.assigned_to_id else None,
            },
            retry=False,
            ignore_result=True,
        )
    except Exception:
        # Celery broker may be offline in unit tests or standalone runs; in-app notification is still persisted.
        pass

    return notif


def _serialize_task(
    db: Session,
    task: RemediationTask,
    *,
    reminder_scheduled: bool = False,
) -> RemediationTaskResponse:
    av = db.get(AssetVulnerability, task.asset_vulnerability_id)
    vuln = db.get(Vulnerability, av.vulnerability_id) if av else None
    asset = db.get(Asset, av.asset_id) if av else None
    assignee = db.get(User, task.assigned_to_id) if task.assigned_to_id else None
    sla_status, hours_remaining = compute_sla_status(task)

    return RemediationTaskResponse(
        id=task.id,
        organization_id=task.organization_id,
        asset_vulnerability_id=task.asset_vulnerability_id,
        vulnerability_id=vuln.id if vuln else uuid.UUID(int=0),
        cve_id=vuln.cve_id if vuln else "UNKNOWN",
        cvss_score=vuln.cvss_score if vuln else None,
        severity=vuln.severity if vuln else "medium",
        asset_id=asset.id if asset else uuid.UUID(int=0),
        asset_hostname=asset.hostname if asset else "unknown",
        asset_criticality=asset.criticality if asset else "medium",
        assigned_to_id=task.assigned_to_id,
        assignee_email=assignee.email if assignee else None,
        title=task.title,
        description=task.description,
        priority=task.priority,
        status=task.status,
        sla_status=sla_status,
        hours_remaining=hours_remaining,
        reminder_scheduled=reminder_scheduled,
        due_at=task.due_at,
        completed_at=task.completed_at,
        created_at=task.created_at,
        updated_at=task.updated_at,
    )


@remediation_router.post(
    "/remediation-tasks",
    response_model=RemediationTaskResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_remediation_task(
    payload: RemediationTaskCreateRequest,
    context: VulnWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> RemediationTaskResponse:
    """Assign a remediation task for an asset vulnerability with SLA tracking and reminders."""
    av = get_tenant_scoped_record(
        db,
        AssetVulnerability,
        payload.asset_vulnerability_id,
        context,
        resource_name="asset_vulnerability",
    )
    vuln = db.get(Vulnerability, av.vulnerability_id)
    asset = db.get(Asset, av.asset_id)
    if vuln is None or asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linked vulnerability or asset not found")

    if payload.assigned_to_id is not None:
        _validate_org_assignee(db, context.organization_id, payload.assigned_to_id)

    computed_priority, sla_hours, computed_due = compute_sla_policy(vuln.severity, asset.criticality)
    due_at = _ensure_utc(payload.due_at) or computed_due
    priority = payload.priority or computed_priority
    title = payload.title or f"Remediate {vuln.cve_id} on {asset.hostname}"

    task = RemediationTask(
        organization_id=context.organization_id,
        asset_vulnerability_id=av.id,
        assigned_to_id=payload.assigned_to_id,
        title=title,
        description=payload.description,
        priority=priority,
        status="open",
        due_at=due_at,
    )
    db.add(task)
    db.flush()

    if av.status == "open":
        av.status = "in_progress"
        av.updated_at = utc_now()

    reminder_scheduled = False
    if payload.schedule_reminder:
        sla_status, _ = compute_sla_status(task)
        _dispatch_reminder_safe(
            db,
            organization_id=context.organization_id,
            task=task,
            cve_id=vuln.cve_id,
            asset_hostname=asset.hostname,
            sla_status=sla_status,
        )
        reminder_scheduled = True

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="remediation.task.created",
        resource_type="remediation_task",
        resource_id=str(task.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={
            "cve_id": vuln.cve_id,
            "asset_hostname": asset.hostname,
            "asset_criticality": asset.criticality,
            "priority": priority,
            "sla_hours": sla_hours,
            "due_at": due_at.isoformat(),
        },
    )
    db.commit()
    db.refresh(task)
    return _serialize_task(db, task, reminder_scheduled=reminder_scheduled)


@remediation_router.get("/remediation-tasks", response_model=list[RemediationTaskResponse])
def list_remediation_tasks(
    context: VulnReadContext,
    db: Annotated[Session, Depends(get_db)],
    task_status: str | None = Query(default=None, alias="status"),
    priority: str | None = Query(default=None),
    sla_status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> list[RemediationTaskResponse]:
    """List tenant-scoped remediation tasks with SLA tracking ordered by due date."""
    stmt = scope_query_to_tenant(select(RemediationTask), RemediationTask, context.organization_id)
    if task_status:
        stmt = stmt.where(RemediationTask.status == task_status.strip().lower())
    if priority:
        stmt = stmt.where(RemediationTask.priority == priority.strip().lower())

    stmt = (
        stmt.order_by(RemediationTask.due_at.asc().nulls_last(), RemediationTask.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    tasks = db.execute(stmt).scalars().all()

    results = [_serialize_task(db, task) for task in tasks]
    if sla_status:
        target_sla = sla_status.strip().lower()
        results = [item for item in results if item.sla_status == target_sla]
    return results


@remediation_router.patch("/remediation-tasks/{task_id}", response_model=RemediationTaskResponse)
def update_remediation_task(
    task_id: uuid.UUID,
    payload: RemediationTaskUpdateRequest,
    context: VulnWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> RemediationTaskResponse:
    """Update a remediation task status, assignee, priority, or SLA due date."""
    task = get_tenant_scoped_record(db, RemediationTask, task_id, context, resource_name="remediation_task")

    if payload.assigned_to_id is not None:
        _validate_org_assignee(db, context.organization_id, payload.assigned_to_id)
        task.assigned_to_id = payload.assigned_to_id

    if payload.priority is not None:
        task.priority = payload.priority
    if payload.due_at is not None:
        task.due_at = _ensure_utc(payload.due_at)
    if payload.description is not None:
        task.description = payload.description
    if payload.status is not None:
        task.status = payload.status
        now = utc_now()
        if payload.status == "completed":
            task.completed_at = now
            av = db.get(AssetVulnerability, task.asset_vulnerability_id)
            if av is not None:
                av.status = "resolved"
                av.resolved_at = now
                av.updated_at = now
        elif payload.status in {"open", "in_progress"}:
            task.completed_at = None

    task.updated_at = utc_now()
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="remediation.task.updated",
        resource_type="remediation_task",
        resource_id=str(task.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"status": task.status, "priority": task.priority},
    )
    db.commit()
    db.refresh(task)
    return _serialize_task(db, task)


@remediation_router.post("/remediation-tasks/{task_id}/remind", response_model=RemediationReminderResponse)
def send_task_reminder(
    task_id: uuid.UUID,
    context: VulnWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> RemediationReminderResponse:
    """Trigger an immediate remediation SLA reminder notification."""
    task = get_tenant_scoped_record(db, RemediationTask, task_id, context, resource_name="remediation_task")
    av = db.get(AssetVulnerability, task.asset_vulnerability_id)
    vuln = db.get(Vulnerability, av.vulnerability_id) if av else None
    asset = db.get(Asset, av.asset_id) if av else None

    sla_status, _ = compute_sla_status(task)
    notif = _dispatch_reminder_safe(
        db,
        organization_id=context.organization_id,
        task=task,
        cve_id=vuln.cve_id if vuln else "UNKNOWN",
        asset_hostname=asset.hostname if asset else "unknown",
        sla_status=sla_status,
    )
    db.commit()
    return RemediationReminderResponse(
        task_id=task.id,
        notification_id=notif.id,
        sla_status=sla_status,
        recipient_user_id=task.assigned_to_id,
        message=notif.message,
        scheduled_at=notif.created_at,
    )


def _build_report_summary(db: Session, organization_id: uuid.UUID) -> dict[str, Any]:
    vulns = db.execute(
        scope_query_to_tenant(select(Vulnerability), Vulnerability, organization_id)
        .order_by(Vulnerability.cvss_score.desc().nulls_last())
    ).scalars().all()

    av_rows = db.execute(
        select(AssetVulnerability, Asset, Vulnerability)
        .join(Asset, AssetVulnerability.asset_id == Asset.id)
        .join(Vulnerability, AssetVulnerability.vulnerability_id == Vulnerability.id)
        .where(AssetVulnerability.organization_id == organization_id)
    ).all()

    tasks = db.execute(
        scope_query_to_tenant(select(RemediationTask), RemediationTask, organization_id)
    ).scalars().all()

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulns:
        sev = v.severity.lower()
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    critical_asset_open = sum(
        1 for av, asset, _v in av_rows if asset.criticality == "critical" and av.status != "resolved"
    )
    open_exposures = sum(1 for av, _asset, _v in av_rows if av.status != "resolved")

    sla_counts = {"on_track": 0, "at_risk": 0, "breached": 0, "completed": 0}
    for task in tasks:
        st, _ = compute_sla_status(task)
        sla_counts[st] = sla_counts.get(st, 0) + 1

    return {
        "total_vulnerabilities": len(vulns),
        "severity_breakdown": severity_counts,
        "total_asset_exposures": len(av_rows),
        "open_asset_exposures": open_exposures,
        "critical_asset_open_exposures": critical_asset_open,
        "remediation_tasks_total": len(tasks),
        "sla_breakdown": sla_counts,
        "top_vulnerabilities": [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "cvss_score": v.cvss_score,
                "severity": v.severity,
            }
            for v in vulns[:10]
        ],
    }


@remediation_router.post(
    "/vulnerabilities/reports",
    response_model=VulnerabilityReportResponse,
    status_code=status.HTTP_201_CREATED,
)
def generate_vulnerability_report(
    context: VulnWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> VulnerabilityReportResponse:
    """Generate and persist a vulnerability & SLA compliance summary report."""
    now = utc_now()
    summary = _build_report_summary(db, context.organization_id)
    report = GeneratedReport(
        organization_id=context.organization_id,
        created_by_id=context.user_id,
        report_type="vulnerability_summary",
        title=f"Vulnerability & SLA Report ({now.strftime('%Y-%m-%d %H:%M UTC')})",
        format="json",
        status="completed",
        parameters_json=summary,
        generated_at=now,
    )
    db.add(report)
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="vulnerability.report.generated",
        resource_type="generated_report",
        resource_id=str(report.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"total_vulnerabilities": summary["total_vulnerabilities"]},
    )
    db.commit()
    db.refresh(report)

    return VulnerabilityReportResponse(
        id=report.id,
        report_type=report.report_type,
        title=report.title,
        status=report.status,
        generated_at=report.generated_at or report.created_at,
        summary=summary,
    )


@remediation_router.get("/vulnerabilities/reports", response_model=list[VulnerabilityReportResponse])
def list_vulnerability_reports(
    context: VulnReadContext,
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
) -> list[VulnerabilityReportResponse]:
    """List previously generated vulnerability & SLA reports."""
    stmt = (
        scope_query_to_tenant(select(GeneratedReport), GeneratedReport, context.organization_id)
        .where(GeneratedReport.report_type == "vulnerability_summary")
        .order_by(GeneratedReport.created_at.desc())
        .limit(limit)
    )
    reports = db.execute(stmt).scalars().all()
    return [
        VulnerabilityReportResponse(
            id=r.id,
            report_type=r.report_type,
            title=r.title,
            status=r.status,
            generated_at=r.generated_at or r.created_at,
            summary=r.parameters_json,
        )
        for r in reports
    ]
