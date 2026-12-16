from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.database import get_db
from app.notifications.models import (
    Notification,
    NotificationRule,
    NotificationWorkflowExecution,
    ScheduledReport,
)
from app.notifications.service import (
    run_escalation_workflow,
    run_remediation_reminders_workflow,
    run_scheduled_report_workflow,
)

notifications_router = APIRouter(prefix="/notifications", tags=["notifications"])

NotifReadContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]
NotifWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]


class NotificationItemResponse(BaseModel):
    id: uuid.UUID
    recipient_user_id: uuid.UUID | None
    channel: str
    title: str
    message: str
    severity: str
    status: str
    is_read: bool
    read_at: datetime | None
    sent_at: datetime | None
    created_at: datetime


class NotificationRuleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    event_type: Literal[
        "incident.critical",
        "incident.assigned",
        "remediation.sla_reminder",
        "incident.escalation",
        "report.scheduled",
    ]
    channel: Literal["in_app", "email", "both"] = "both"
    severity_threshold: Literal["info", "low", "medium", "high", "critical"] = "high"
    recipient_emails: list[str] = Field(default_factory=list)
    escalation_minutes: int | None = Field(default=60, ge=1, le=10080)
    is_active: bool = True


class NotificationRuleUpdateRequest(BaseModel):
    is_active: bool | None = None
    channel: Literal["in_app", "email", "both"] | None = None
    severity_threshold: Literal["info", "low", "medium", "high", "critical"] | None = None
    recipient_emails: list[str] | None = None
    escalation_minutes: int | None = Field(default=None, ge=1, le=10080)


class NotificationRuleResponse(BaseModel):
    id: uuid.UUID
    name: str
    event_type: str
    channel: str
    severity_threshold: str
    recipient_emails: list[str]
    escalation_minutes: int | None
    is_active: bool
    created_at: datetime


class ScheduledReportCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    report_type: Literal["executive", "incident", "compliance", "vulnerability"] = "executive"
    format: Literal["json", "csv", "pdf"] = "pdf"
    schedule_cron: str = Field(default="0 8 * * 1", min_length=3, max_length=64)
    recipient_emails: list[str] = Field(default_factory=list)
    is_active: bool = True


class ScheduledReportResponse(BaseModel):
    id: uuid.UUID
    name: str
    report_type: str
    format: str
    schedule_cron: str
    recipient_emails: list[str]
    is_active: bool
    last_run_at: datetime | None
    next_run_at: datetime | None
    created_at: datetime


class WorkflowExecutionResponse(BaseModel):
    id: uuid.UUID
    rule_id: uuid.UUID | None
    workflow_type: str
    trigger_event: str
    resource_type: str
    resource_id: str
    channel: str
    status: str
    recipients: list[str]
    details: dict[str, Any]
    executed_at: datetime


class EscalationRunRequest(BaseModel):
    incident_id: uuid.UUID | None = None
    threshold_minutes: int = Field(default=60, ge=0, le=10080)
    escalate_to_emails: list[str] = Field(default_factory=list)


class ReminderRunRequest(BaseModel):
    within_hours: int = Field(default=24, ge=1, le=720)


class WorkflowRunSummaryResponse(BaseModel):
    triggered_count: int
    executions: list[WorkflowExecutionResponse]


@notifications_router.get("", response_model=list[NotificationItemResponse])
def list_notifications(
    context: NotifReadContext,
    db: Annotated[Session, Depends(get_db)],
    unread_only: bool = Query(default=False),
    channel: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[NotificationItemResponse]:
    """List tenant-scoped notifications."""
    stmt = scope_query_to_tenant(select(Notification), Notification, context.organization_id)
    if unread_only:
        stmt = stmt.where(Notification.is_read.is_(False))
    if channel:
        stmt = stmt.where(Notification.channel == channel)
    rows = db.scalars(stmt.order_by(Notification.created_at.desc()).limit(limit).offset(offset)).all()
    return [
        NotificationItemResponse(
            id=row.id,
            recipient_user_id=row.recipient_user_id,
            channel=row.channel,
            title=row.title,
            message=row.message,
            severity=row.severity,
            status=row.status,
            is_read=row.is_read,
            read_at=row.read_at,
            sent_at=row.sent_at,
            created_at=row.created_at,
        )
        for row in rows
    ]


@notifications_router.post("/{notification_id}/read", response_model=NotificationItemResponse)
def mark_notification_read(
    notification_id: uuid.UUID,
    context: NotifReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> NotificationItemResponse:
    """Mark a tenant-scoped notification as read."""
    notif = get_tenant_scoped_record(
        db, Notification, notification_id, context, resource_name="notification"
    )
    notif.is_read = True
    notif.status = "read"
    notif.read_at = datetime.now(UTC)
    db.commit()
    db.refresh(notif)
    return NotificationItemResponse(
        id=notif.id,
        recipient_user_id=notif.recipient_user_id,
        channel=notif.channel,
        title=notif.title,
        message=notif.message,
        severity=notif.severity,
        status=notif.status,
        is_read=notif.is_read,
        read_at=notif.read_at,
        sent_at=notif.sent_at,
        created_at=notif.created_at,
    )


@notifications_router.get("/rules", response_model=list[NotificationRuleResponse])
def list_notification_rules(
    context: NotifReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[NotificationRuleResponse]:
    """List configurable notification rules for the tenant."""
    rows = db.scalars(
        scope_query_to_tenant(select(NotificationRule), NotificationRule, context.organization_id).order_by(
            NotificationRule.created_at.desc()
        )
    ).all()
    return [
        NotificationRuleResponse(
            id=r.id,
            name=r.name,
            event_type=r.event_type,
            channel=r.channel,
            severity_threshold=r.severity_threshold,
            recipient_emails=list(r.recipient_emails or []),
            escalation_minutes=r.escalation_minutes,
            is_active=r.is_active,
            created_at=r.created_at,
        )
        for r in rows
    ]


@notifications_router.post(
    "/rules",
    response_model=NotificationRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_notification_rule(
    payload: NotificationRuleCreateRequest,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> NotificationRuleResponse:
    """Create a configurable notification rule."""
    existing = db.scalar(
        scope_query_to_tenant(select(NotificationRule), NotificationRule, context.organization_id).where(
            NotificationRule.name == payload.name
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A notification rule with this name already exists",
        )
    rule = NotificationRule(
        organization_id=context.organization_id,
        name=payload.name.strip(),
        event_type=payload.event_type,
        channel=payload.channel,
        severity_threshold=payload.severity_threshold,
        recipient_emails=payload.recipient_emails,
        escalation_minutes=payload.escalation_minutes,
        is_active=payload.is_active,
    )
    db.add(rule)
    db.flush()
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="notification_rule.created",
        resource_type="notification_rule",
        resource_id=str(rule.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"event_type": rule.event_type, "channel": rule.channel},
    )
    db.commit()
    db.refresh(rule)
    return NotificationRuleResponse(
        id=rule.id,
        name=rule.name,
        event_type=rule.event_type,
        channel=rule.channel,
        severity_threshold=rule.severity_threshold,
        recipient_emails=list(rule.recipient_emails or []),
        escalation_minutes=rule.escalation_minutes,
        is_active=rule.is_active,
        created_at=rule.created_at,
    )


@notifications_router.patch("/rules/{rule_id}", response_model=NotificationRuleResponse)
def update_notification_rule(
    rule_id: uuid.UUID,
    payload: NotificationRuleUpdateRequest,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> NotificationRuleResponse:
    """Update a configurable notification rule."""
    rule = get_tenant_scoped_record(
        db, NotificationRule, rule_id, context, resource_name="notification_rule"
    )
    if payload.is_active is not None:
        rule.is_active = payload.is_active
    if payload.channel is not None:
        rule.channel = payload.channel
    if payload.severity_threshold is not None:
        rule.severity_threshold = payload.severity_threshold
    if payload.recipient_emails is not None:
        rule.recipient_emails = payload.recipient_emails
    if payload.escalation_minutes is not None:
        rule.escalation_minutes = payload.escalation_minutes
    db.commit()
    db.refresh(rule)
    return NotificationRuleResponse(
        id=rule.id,
        name=rule.name,
        event_type=rule.event_type,
        channel=rule.channel,
        severity_threshold=rule.severity_threshold,
        recipient_emails=list(rule.recipient_emails or []),
        escalation_minutes=rule.escalation_minutes,
        is_active=rule.is_active,
        created_at=rule.created_at,
    )


@notifications_router.get("/scheduled-reports", response_model=list[ScheduledReportResponse])
def list_scheduled_reports(
    context: NotifReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> list[ScheduledReportResponse]:
    """List scheduled reports for the tenant."""
    rows = db.scalars(
        scope_query_to_tenant(select(ScheduledReport), ScheduledReport, context.organization_id).order_by(
            ScheduledReport.created_at.desc()
        )
    ).all()
    return [
        ScheduledReportResponse(
            id=r.id,
            name=r.name,
            report_type=r.report_type,
            format=r.format,
            schedule_cron=r.schedule_cron,
            recipient_emails=list(r.recipient_emails or []),
            is_active=r.is_active,
            last_run_at=r.last_run_at,
            next_run_at=r.next_run_at,
            created_at=r.created_at,
        )
        for r in rows
    ]


@notifications_router.post(
    "/scheduled-reports",
    response_model=ScheduledReportResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_scheduled_report(
    payload: ScheduledReportCreateRequest,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> ScheduledReportResponse:
    """Create a scheduled report configuration."""
    now = datetime.now(UTC)
    scheduled = ScheduledReport(
        organization_id=context.organization_id,
        created_by_id=context.user_id,
        name=payload.name.strip(),
        report_type=payload.report_type,
        format=payload.format,
        schedule_cron=payload.schedule_cron.strip(),
        recipient_emails=payload.recipient_emails,
        is_active=payload.is_active,
        next_run_at=now + timedelta(days=1),
    )
    db.add(scheduled)
    db.commit()
    db.refresh(scheduled)
    return ScheduledReportResponse(
        id=scheduled.id,
        name=scheduled.name,
        report_type=scheduled.report_type,
        format=scheduled.format,
        schedule_cron=scheduled.schedule_cron,
        recipient_emails=list(scheduled.recipient_emails or []),
        is_active=scheduled.is_active,
        last_run_at=scheduled.last_run_at,
        next_run_at=scheduled.next_run_at,
        created_at=scheduled.created_at,
    )


@notifications_router.post(
    "/scheduled-reports/{report_id}/run",
    response_model=WorkflowRunSummaryResponse,
)
def trigger_scheduled_report(
    report_id: uuid.UUID,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> WorkflowRunSummaryResponse:
    """Run a scheduled report immediately and deliver notifications."""
    scheduled = get_tenant_scoped_record(
        db, ScheduledReport, report_id, context, resource_name="scheduled_report"
    )
    _, executions = run_scheduled_report_workflow(db, context=context, scheduled=scheduled)
    db.commit()
    return WorkflowRunSummaryResponse(
        triggered_count=len(executions),
        executions=[
            WorkflowExecutionResponse(
                id=ex.id,
                rule_id=ex.rule_id,
                workflow_type=ex.workflow_type,
                trigger_event=ex.trigger_event,
                resource_type=ex.resource_type,
                resource_id=ex.resource_id,
                channel=ex.channel,
                status=ex.status,
                recipients=list(ex.recipients or []),
                details=dict(ex.details or {}),
                executed_at=ex.executed_at,
            )
            for ex in executions
        ],
    )


@notifications_router.post("/escalations/run", response_model=WorkflowRunSummaryResponse)
def execute_escalations(
    payload: EscalationRunRequest,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> WorkflowRunSummaryResponse:
    """Run escalation workflow for overdue critical/high incidents."""
    executions = run_escalation_workflow(
        db,
        organization_id=context.organization_id,
        incident_id=payload.incident_id,
        threshold_minutes=payload.threshold_minutes,
        escalate_to_emails=payload.escalate_to_emails,
    )
    db.commit()
    return WorkflowRunSummaryResponse(
        triggered_count=len(executions),
        executions=[
            WorkflowExecutionResponse(
                id=ex.id,
                rule_id=ex.rule_id,
                workflow_type=ex.workflow_type,
                trigger_event=ex.trigger_event,
                resource_type=ex.resource_type,
                resource_id=ex.resource_id,
                channel=ex.channel,
                status=ex.status,
                recipients=list(ex.recipients or []),
                details=dict(ex.details or {}),
                executed_at=ex.executed_at,
            )
            for ex in executions
        ],
    )


@notifications_router.post("/remediation-reminders/run", response_model=WorkflowRunSummaryResponse)
def execute_remediation_reminders(
    payload: ReminderRunRequest,
    context: NotifWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> WorkflowRunSummaryResponse:
    """Run remediation SLA reminder workflow for tasks due soon or overdue."""
    executions = run_remediation_reminders_workflow(
        db,
        organization_id=context.organization_id,
        within_hours=payload.within_hours,
    )
    db.commit()
    return WorkflowRunSummaryResponse(
        triggered_count=len(executions),
        executions=[
            WorkflowExecutionResponse(
                id=ex.id,
                rule_id=ex.rule_id,
                workflow_type=ex.workflow_type,
                trigger_event=ex.trigger_event,
                resource_type=ex.resource_type,
                resource_id=ex.resource_id,
                channel=ex.channel,
                status=ex.status,
                recipients=list(ex.recipients or []),
                details=dict(ex.details or {}),
                executed_at=ex.executed_at,
            )
            for ex in executions
        ],
    )


@notifications_router.get("/workflows", response_model=list[WorkflowExecutionResponse])
def list_workflow_executions(
    context: NotifReadContext,
    db: Annotated[Session, Depends(get_db)],
    workflow_type: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[WorkflowExecutionResponse]:
    """List tenant-scoped notification workflow execution history."""
    stmt = scope_query_to_tenant(
        select(NotificationWorkflowExecution),
        NotificationWorkflowExecution,
        context.organization_id,
    )
    if workflow_type:
        stmt = stmt.where(NotificationWorkflowExecution.workflow_type == workflow_type)
    rows = db.scalars(
        stmt.order_by(NotificationWorkflowExecution.executed_at.desc()).limit(limit).offset(offset)
    ).all()
    return [
        WorkflowExecutionResponse(
            id=row.id,
            rule_id=row.rule_id,
            workflow_type=row.workflow_type,
            trigger_event=row.trigger_event,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            channel=row.channel,
            status=row.status,
            recipients=list(row.recipients or []),
            details=dict(row.details or {}),
            executed_at=row.executed_at,
        )
        for row in rows
    ]
