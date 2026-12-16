from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
import logging
import os
import smtplib
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.models import TenantContext, User
from app.auth.tenants import scope_query_to_tenant
from app.notifications.models import (
    GeneratedReport,
    Notification,
    NotificationRule,
    NotificationWorkflowExecution,
    ScheduledReport,
)

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def send_email_notification(
    *,
    recipients: list[str],
    subject: str,
    body: str,
) -> dict[str, Any]:
    """Deliver an email notification via SMTP when configured, or record local delivery."""
    clean_recipients = [r.strip() for r in recipients if r and "@" in r]
    if not clean_recipients:
        return {"mode": "skipped", "reason": "no_valid_recipients", "recipients": []}

    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if not smtp_host:
        logger.info("Simulated email delivery to %s: %s", clean_recipients, subject)
        return {"mode": "simulated", "recipients": clean_recipients, "subject": subject}

    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_sender = os.environ.get("SMTP_SENDER", "noreply@sentinelx.ai")
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_sender
    msg["To"] = ", ".join(clean_recipients)
    msg.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=5) as server:
            smtp_user = os.environ.get("SMTP_USER", "").strip()
            smtp_pass = os.environ.get("SMTP_PASSWORD", "").strip()
            if smtp_user and smtp_pass:
                server.starttls()
                server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return {"mode": "smtp", "recipients": clean_recipients, "subject": subject}
    except Exception as exc:
        logger.warning("SMTP delivery failed (%s); falling back to audit log", type(exc).__name__)
        return {
            "mode": "smtp_fallback",
            "error": type(exc).__name__,
            "recipients": clean_recipients,
            "subject": subject,
        }


def _severity_meets_threshold(severity: str, threshold: str) -> bool:
    return _SEVERITY_RANK.get(severity.lower(), 2) >= _SEVERITY_RANK.get(threshold.lower(), 2)


def dispatch_notification_workflow(
    db: Session,
    *,
    organization_id: uuid.UUID,
    workflow_type: str,
    trigger_event: str,
    resource_type: str,
    resource_id: str,
    title: str,
    message: str,
    severity: str = "high",
    recipient_user_id: uuid.UUID | None = None,
    recipient_emails: list[str] | None = None,
    details: dict[str, Any] | None = None,
    require_matching_rule: bool = False,
) -> list[NotificationWorkflowExecution]:
    """Evaluate matching notification rules, create in-app/email notifications, and record execution history."""
    now = datetime.now(UTC)
    rules = db.scalars(
        scope_query_to_tenant(select(NotificationRule), NotificationRule, organization_id).where(
            NotificationRule.is_active.is_(True),
            NotificationRule.event_type == trigger_event,
        )
    ).all()

    matching_rules = [r for r in rules if _severity_meets_threshold(severity, r.severity_threshold)]
    if require_matching_rule and not matching_rules:
        return []
    executions: list[NotificationWorkflowExecution] = []

    base_emails = list(dict.fromkeys([e for e in (recipient_emails or []) if e]))
    if not base_emails and recipient_user_id is not None:
        user = db.scalar(select(User).where(User.id == recipient_user_id))
        if user is not None and user.email:
            base_emails.append(user.email)

    targets: list[tuple[NotificationRule | None, str, list[str]]] = []
    if matching_rules:
        for rule in matching_rules:
            merged_emails = list(dict.fromkeys([*base_emails, *(rule.recipient_emails or [])]))
            targets.append((rule, rule.channel, merged_emails))
    else:
        targets.append((None, "both" if base_emails else "in_app", base_emails))

    for rule, channel, emails in targets:
        delivery_details: dict[str, Any] = dict(details or {})
        if channel in {"in_app", "both"}:
            in_app = Notification(
                organization_id=organization_id,
                recipient_user_id=recipient_user_id,
                channel="in_app",
                title=title[:255],
                message=message,
                severity=severity,
                status="unread",
                is_read=False,
                sent_at=now,
            )
            db.add(in_app)
            delivery_details["in_app_created"] = True

        if channel in {"email", "both"}:
            email_result = send_email_notification(
                recipients=emails,
                subject=f"[SentinelX AI] {title}",
                body=message,
            )
            delivery_details["email_delivery"] = email_result
            if emails:
                email_notif = Notification(
                    organization_id=organization_id,
                    recipient_user_id=recipient_user_id,
                    channel="email",
                    title=title[:255],
                    message=message,
                    severity=severity,
                    status="sent",
                    is_read=True,
                    sent_at=now,
                )
                db.add(email_notif)

        execution = NotificationWorkflowExecution(
            organization_id=organization_id,
            rule_id=rule.id if rule else None,
            workflow_type=workflow_type,
            trigger_event=trigger_event,
            resource_type=resource_type,
            resource_id=resource_id,
            channel=channel,
            status="delivered",
            recipients=emails,
            details=delivery_details,
            executed_at=now,
        )
        db.add(execution)
        executions.append(execution)

    db.flush()
    return executions


def run_escalation_workflow(
    db: Session,
    *,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID | None = None,
    threshold_minutes: int = 60,
    escalate_to_emails: list[str] | None = None,
) -> list[NotificationWorkflowExecution]:
    """Escalate open critical/high incidents that exceed the SLA threshold (or a targeted incident)."""
    from app.incidents.models import SecurityIncident

    now = datetime.now(UTC)
    stmt = scope_query_to_tenant(select(SecurityIncident), SecurityIncident, organization_id).where(
        SecurityIncident.status.notin_(["resolved", "closed"]),
        SecurityIncident.severity.in_(["critical", "high"]),
    )
    if incident_id is not None:
        stmt = stmt.where(SecurityIncident.id == incident_id)

    incidents = db.scalars(stmt).all()
    executions: list[NotificationWorkflowExecution] = []
    for inc in incidents:
        detected = _ensure_utc(inc.detected_at) or now
        age_minutes = max(0.0, (now - detected).total_seconds() / 60.0)
        if incident_id is None and age_minutes < threshold_minutes:
            continue

        new_ex = dispatch_notification_workflow(
            db,
            organization_id=organization_id,
            workflow_type="escalation",
            trigger_event="incident.escalation",
            resource_type="incident",
            resource_id=str(inc.id),
            title=f"Escalation: {inc.incident_number} ({inc.severity.upper()})",
            message=(
                f"Incident {inc.incident_number} '{inc.title}' remains {inc.status} "
                f"after {round(age_minutes, 1)} minutes and has been escalated."
            ),
            severity=inc.severity,
            recipient_emails=escalate_to_emails,
            details={
                "incident_number": inc.incident_number,
                "age_minutes": round(age_minutes, 1),
                "threshold_minutes": threshold_minutes,
            },
        )
        executions.extend(new_ex)
    return executions


def run_remediation_reminders_workflow(
    db: Session,
    *,
    organization_id: uuid.UUID,
    within_hours: int = 24,
) -> list[NotificationWorkflowExecution]:
    """Deliver SLA reminders for open remediation tasks due soon or overdue."""
    from app.vulnerabilities.models import RemediationTask

    now = datetime.now(UTC)
    cutoff = now + timedelta(hours=within_hours)
    tasks = db.scalars(
        scope_query_to_tenant(select(RemediationTask), RemediationTask, organization_id).where(
            RemediationTask.status.notin_(["completed", "closed", "resolved"]),
        )
    ).all()

    executions: list[NotificationWorkflowExecution] = []
    for task in tasks:
        due = _ensure_utc(task.due_at)
        if due is not None and due > cutoff:
            continue
        is_overdue = due is not None and due <= now
        severity = "critical" if is_overdue else "high"
        status_label = "OVERDUE" if is_overdue else "DUE SOON"
        new_ex = dispatch_notification_workflow(
            db,
            organization_id=organization_id,
            workflow_type="remediation_reminder",
            trigger_event="remediation.sla_reminder",
            resource_type="remediation_task",
            resource_id=str(task.id),
            title=f"Remediation SLA {status_label}: {task.title}",
            message=(
                f"Remediation task '{task.title}' (priority {task.priority}) is {status_label.lower()}."
            ),
            severity=severity,
            recipient_user_id=task.assigned_to_id,
            details={
                "priority": task.priority,
                "due_at": due.isoformat() if due else None,
                "overdue": is_overdue,
            },
        )
        executions.extend(new_ex)
    return executions


def run_scheduled_report_workflow(
    db: Session,
    *,
    context: TenantContext,
    scheduled: ScheduledReport,
) -> tuple[GeneratedReport, list[NotificationWorkflowExecution]]:
    """Execute a scheduled report, persist metadata, and notify recipients."""
    from app.analytics.reports import GenerateReportRequest, build_security_report

    now = datetime.now(UTC)
    report_type = scheduled.report_type
    if report_type not in {"executive", "incident", "compliance", "vulnerability"}:
        report_type = "executive"
    report_format = scheduled.format if scheduled.format in {"json", "csv", "pdf"} else "pdf"

    generated_payload = build_security_report(
        db,
        context,
        GenerateReportRequest(report_type=report_type, format=report_format),  # type: ignore[arg-type]
    )
    stored = GeneratedReport(
        organization_id=context.organization_id,
        created_by_id=context.user_id,
        report_type=report_type,
        title=f"{scheduled.name} ({now.date().isoformat()})",
        format=report_format,
        status="completed",
        parameters_json={"scheduled_report_id": str(scheduled.id), "report_id": str(generated_payload.report_id)},
        generated_at=now,
    )
    db.add(stored)
    scheduled.last_run_at = now
    scheduled.next_run_at = now + timedelta(days=1)
    db.flush()

    executions = dispatch_notification_workflow(
        db,
        organization_id=context.organization_id,
        workflow_type="scheduled_report",
        trigger_event="report.scheduled",
        resource_type="scheduled_report",
        resource_id=str(scheduled.id),
        title=f"Scheduled Report Ready: {scheduled.name}",
        message=(
            f"Scheduled {report_type} report ({report_format.upper()}) generated with "
            f"{generated_payload.total_records} records."
        ),
        severity="info",
        recipient_user_id=context.user_id,
        recipient_emails=list(scheduled.recipient_emails or []),
        details={
            "generated_report_id": str(stored.id),
            "report_type": report_type,
            "format": report_format,
        },
    )
    return stored, executions
