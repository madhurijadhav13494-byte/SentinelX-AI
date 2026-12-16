from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.safety import classify_action_impact
from app.assets.models import Asset, AssetActivityLog
from app.audit.logger import record_audit_event
from app.auth.models import OrganizationMember, TenantContext, User
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.incidents.models import IncidentAssignment, IncidentComment, IncidentHistory, SecurityIncident
from app.notifications.models import Notification
from app.response.models import ApprovalRequest, ResponseExecution, ResponsePlaybook

APPROVED_SECURITY_TOOLS: frozenset[str] = frozenset(
    {
        "edr_crowdstrike",
        "siem_opensearch",
        "firewall_paloalto",
        "iam_okta",
        "ticketing_jira",
        "soar_webhook",
    }
)

HIGH_IMPACT_STEP_TYPES: frozenset[str] = frozenset(
    {
        "isolate_asset",
        "isolate_production_asset",
        "quarantine_asset",
        "disable_account",
        "disable_user",
        "revoke_sessions",
        "block_production_traffic",
    }
)


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat()


def is_high_impact_step(step: dict[str, Any], playbook_requires_approval: bool = True) -> bool:
    """Return True if a playbook step is high-impact and must be gated by human approval."""
    step_type = str(step.get("type", "")).strip().lower()
    if step_type in HIGH_IMPACT_STEP_TYPES:
        return True
    if bool(step.get("high_impact", False)):
        return True
    if bool(step.get("requires_approval", False)) and playbook_requires_approval:
        return True
    action_text = f"{step_type} {step.get('name', '')} {step.get('action', '')}"
    _impact, requires_approval = classify_action_impact(action_text)
    return requires_approval


def _append_execution_log(db: Session, execution: ResponseExecution, entry: dict[str, Any]) -> None:
    """Append a step execution record using list reassignment so SQLAlchemy persists JSON changes."""
    execution.execution_log = [*list(execution.execution_log or []), entry]
    db.flush()


def _resolve_assignee(db: Session, organization_id: uuid.UUID, step: dict[str, Any]) -> User | None:
    base_stmt = (
        select(User)
        .join(OrganizationMember, OrganizationMember.user_id == User.id)
        .where(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.is_active.is_(True),
            User.is_active.is_(True),
        )
    )
    assignee_id = step.get("assignee_id")
    if assignee_id:
        try:
            uid = uuid.UUID(str(assignee_id))
            user = db.execute(base_stmt.where(User.id == uid)).scalar_one_or_none()
            if user is not None:
                return user
        except ValueError:
            pass
    assignee_email = step.get("assignee_email")
    if assignee_email:
        user = db.execute(base_stmt.where(User.email == str(assignee_email).strip().lower())).scalar_one_or_none()
        if user is not None:
            return user
    return db.execute(base_stmt.order_by(User.created_at.asc())).scalars().first()


def _execute_standard_step(
    db: Session,
    context: TenantContext,
    execution: ResponseExecution,
    step: dict[str, Any],
    runtime_ctx: dict[str, Any],
) -> dict[str, Any]:
    """Execute a non-high-impact playbook step and return structured details."""
    if bool(step.get("simulate_failure", False)):
        raise RuntimeError(str(step.get("failure_reason") or "Simulated playbook step failure"))

    step_type = str(step.get("type", "custom")).strip().lower()
    incident_id = execution.incident_id

    if step_type == "assign_investigation":
        assignee = _resolve_assignee(db, context.organization_id, step)
        task_title = str(step.get("task") or step.get("name") or "Investigate security incident")
        role = str(step.get("role") or "responder")
        if incident_id is not None and assignee is not None:
            existing = db.execute(
                select(IncidentAssignment).where(
                    IncidentAssignment.incident_id == incident_id,
                    IncidentAssignment.assignee_id == assignee.id,
                    IncidentAssignment.is_active.is_(True),
                )
            ).scalar_one_or_none()
            if existing is None:
                db.add(
                    IncidentAssignment(
                        organization_id=context.organization_id,
                        incident_id=incident_id,
                        assignee_id=assignee.id,
                        assigned_by_id=context.user_id,
                        role=role,
                        is_active=True,
                    )
                )
            db.add(
                IncidentComment(
                    organization_id=context.organization_id,
                    incident_id=incident_id,
                    author_id=context.user_id,
                    body=f"[Playbook Task] Assigned '{task_title}' to {assignee.email}",
                    is_internal=True,
                )
            )
            db.add(
                IncidentHistory(
                    organization_id=context.organization_id,
                    incident_id=incident_id,
                    actor_id=context.user_id,
                    event_type="playbook_task_assigned",
                    summary=f"Playbook assigned investigation task '{task_title}' to {assignee.email}",
                    details_json={
                        "execution_id": str(execution.id),
                        "assignee_id": str(assignee.id),
                        "actor_email": context.email,
                    },
                )
            )
            db.flush()
        return {
            "task": task_title,
            "assigned_to": assignee.email if assignee else None,
            "assignee_id": str(assignee.id) if assignee else None,
            "incident_id": str(incident_id) if incident_id else None,
        }

    if step_type == "notify_team":
        channel = str(step.get("channel") or "slack")
        severity = str(step.get("severity") or "high")
        title = str(step.get("title") or step.get("name") or "Playbook Security Notification")
        message = str(
            step.get("message")
            or f"Automated response playbook execution {execution.id} triggered notification on {channel}."
        )
        notification = Notification(
            organization_id=context.organization_id,
            recipient_user_id=context.user_id,
            channel=channel,
            title=title[:255],
            message=message,
            severity=severity,
            status="sent",
            sent_at=datetime.now(UTC),
        )
        db.add(notification)
        db.flush()
        return {
            "notification_id": str(notification.id),
            "channel": channel,
            "severity": severity,
            "title": notification.title,
        }

    if step_type == "recommend_remediation":
        recommendations = step.get("recommendations") or [
            "Review correlated telemetry and preserve forensic artifacts",
            "Verify endpoint integrity and rotate potentially exposed credentials",
            "Confirm containment scope with Security Admin before isolating production assets",
        ]
        if not isinstance(recommendations, list):
            recommendations = [str(recommendations)]
        if incident_id is not None:
            db.add(
                IncidentComment(
                    organization_id=context.organization_id,
                    incident_id=incident_id,
                    author_id=context.user_id,
                    body="[Playbook Remediation Recommendations]\n- " + "\n- ".join(str(r) for r in recommendations),
                    is_internal=True,
                )
            )
            db.flush()
        return {"recommendations": [str(r) for r in recommendations]}

    if step_type == "tool_integration":
        tool = str(step.get("tool") or "").strip().lower()
        if tool not in APPROVED_SECURITY_TOOLS:
            raise ValueError(f"Security tool '{tool or 'unknown'}' is not in the approved integrations list")
        action = str(step.get("action") or "query_context")
        target = str(step.get("target") or runtime_ctx.get("target") or "incident-scope")
        return {
            "tool": tool,
            "action": action,
            "target": target,
            "integration_status": "executed",
            "reference_id": f"{tool}-{str(execution.id)[:8]}",
        }

    return {"step_type": step_type, "context": runtime_ctx, "executed": True}


def _execute_approved_high_impact_step(
    db: Session,
    context: TenantContext,
    execution: ResponseExecution,
    step: dict[str, Any],
    runtime_ctx: dict[str, Any],
) -> dict[str, Any]:
    """Execute a high-impact step ONLY after explicit human approval has been granted."""
    step_type = str(step.get("type", "")).strip().lower()
    if step_type in {"isolate_asset", "isolate_production_asset", "quarantine_asset"}:
        raw_asset_id = step.get("asset_id") or runtime_ctx.get("asset_id")
        if raw_asset_id:
            asset = get_tenant_scoped_record(
                db,
                Asset,
                uuid.UUID(str(raw_asset_id)),
                context,
                resource_name="Asset",
            )
            previous_status = asset.status
            asset.status = "isolated"
            db.add(
                AssetActivityLog(
                    organization_id=context.organization_id,
                    asset_id=asset.id,
                    actor_user_id=context.user_id,
                    activity_type="asset_isolated",
                    description=f"Asset '{asset.hostname}' isolated after human approval (execution {execution.id})",
                    metadata_json={
                        "previous_status": previous_status,
                        "new_status": "isolated",
                        "execution_id": str(execution.id),
                    },
                )
            )
            db.flush()
            return {"asset_id": str(asset.id), "hostname": asset.hostname, "status": asset.status}
        return {"action": step_type, "status": "isolated_simulated", "target": step.get("target")}

    if step_type in {"disable_account", "disable_user"}:
        raw_user_id = step.get("target_user_id") or runtime_ctx.get("target_user_id")
        if raw_user_id:
            user = db.execute(
                select(User)
                .join(OrganizationMember, OrganizationMember.user_id == User.id)
                .where(
                    User.id == uuid.UUID(str(raw_user_id)),
                    OrganizationMember.organization_id == context.organization_id,
                )
            ).scalar_one_or_none()
            if user is not None:
                user.is_active = False
                db.flush()
                return {"target_user_id": str(user.id), "email": user.email, "is_active": user.is_active}
        return {"action": step_type, "status": "account_disabled_simulated", "target": step.get("target")}

    return {"action": step_type, "approved_execution": True}


def _run_steps_from_index(
    db: Session,
    context: TenantContext,
    playbook: ResponsePlaybook,
    execution: ResponseExecution,
    start_index: int,
    runtime_ctx: dict[str, Any],
) -> ResponseExecution:
    steps = list(playbook.steps_json or [])
    for idx in range(start_index, len(steps)):
        step = dict(steps[idx])
        step_name = str(step.get("name") or step.get("type") or f"step-{idx + 1}")
        step_type = str(step.get("type") or "custom").strip().lower()
        started_at = _utc_iso()

        if is_high_impact_step(step, playbook_requires_approval=playbook.requires_approval):
            action_summary = str(
                step.get("action_summary")
                or f"High-impact action '{step_name}' ({step_type}) requires human approval"
            )[:512]
            approval = ApprovalRequest(
                organization_id=context.organization_id,
                execution_id=execution.id,
                requested_by_id=context.user_id,
                action_summary=action_summary,
                status="pending",
            )
            db.add(approval)
            db.flush()
            execution.status = "awaiting_approval"
            _append_execution_log(
                db,
                execution,
                {
                    "step_index": idx,
                    "step_name": step_name,
                    "step_type": step_type,
                    "status": "awaiting_approval",
                    "approval_request_id": str(approval.id),
                    "started_at": started_at,
                    "completed_at": None,
                    "details": {"action_summary": action_summary, "runtime_context": runtime_ctx},
                    "error": None,
                },
            )
            record_audit_event(
                db,
                organization_id=context.organization_id,
                action="response.approval.requested",
                resource_type="approval_request",
                resource_id=str(approval.id),
                outcome="success",
                actor_user_id=context.user_id,
                actor_email=context.email,
                actor_role=context.role,
                details={
                    "execution_id": str(execution.id),
                    "playbook_id": str(playbook.id),
                    "step_index": idx,
                    "step_type": step_type,
                },
            )
            db.commit()
            return execution

        try:
            details = _execute_standard_step(db, context, execution, step, runtime_ctx)
            _append_execution_log(
                db,
                execution,
                {
                    "step_index": idx,
                    "step_name": step_name,
                    "step_type": step_type,
                    "status": "completed",
                    "started_at": started_at,
                    "completed_at": _utc_iso(),
                    "details": details,
                    "error": None,
                },
            )
        except Exception as exc:
            execution.status = "failed"
            execution.completed_at = datetime.now(UTC)
            _append_execution_log(
                db,
                execution,
                {
                    "step_index": idx,
                    "step_name": step_name,
                    "step_type": step_type,
                    "status": "failed",
                    "started_at": started_at,
                    "completed_at": _utc_iso(),
                    "details": {},
                    "error": str(exc),
                },
            )
            record_audit_event(
                db,
                organization_id=context.organization_id,
                action="response.playbook.failed",
                resource_type="response_execution",
                resource_id=str(execution.id),
                outcome="failure",
                actor_user_id=context.user_id,
                actor_email=context.email,
                actor_role=context.role,
                details={"playbook_id": str(playbook.id), "failed_step": step_name, "error": str(exc)},
            )
            db.commit()
            return execution

    execution.status = "completed"
    execution.completed_at = datetime.now(UTC)
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="response.playbook.completed",
        resource_type="response_execution",
        resource_id=str(execution.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"playbook_id": str(playbook.id), "steps_executed": len(execution.execution_log or [])},
    )
    db.commit()
    return execution


def trigger_playbook(
    db: Session,
    context: TenantContext,
    playbook_id: uuid.UUID,
    *,
    incident_id: uuid.UUID | None = None,
    runtime_context: dict[str, Any] | None = None,
) -> ResponseExecution:
    """Trigger a tenant-scoped response playbook and persist full execution history."""
    playbook = get_tenant_scoped_record(
        db,
        ResponsePlaybook,
        playbook_id,
        context,
        resource_name="Response playbook",
    )
    if not playbook.is_active:
        raise ValueError("Response playbook is inactive")

    if incident_id is not None:
        get_tenant_scoped_record(
            db,
            SecurityIncident,
            incident_id,
            context,
            resource_name="Security incident",
        )

    execution = ResponseExecution(
        organization_id=context.organization_id,
        playbook_id=playbook.id,
        incident_id=incident_id,
        triggered_by_id=context.user_id,
        status="running",
        execution_log=[],
    )
    db.add(execution)
    db.flush()

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="response.playbook.triggered",
        resource_type="response_execution",
        resource_id=str(execution.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"playbook_id": str(playbook.id), "incident_id": str(incident_id) if incident_id else None},
    )

    return _run_steps_from_index(
        db,
        context,
        playbook,
        execution,
        start_index=0,
        runtime_ctx=dict(runtime_context or {}),
    )


def decide_approval_request(
    db: Session,
    context: TenantContext,
    approval_id: uuid.UUID,
    *,
    decision: str,
    decision_notes: str | None = None,
) -> ApprovalRequest:
    """Approve or reject a pending high-impact approval request and update execution state."""
    if "org:manage" not in context.permissions:
        raise PermissionError(
            f"User role '{context.role}' lacks 'org:manage' permission required to authorize sensitive actions"
        )
    approval = get_tenant_scoped_record(
        db,
        ApprovalRequest,
        approval_id,
        context,
        resource_name="Approval request",
    )
    if approval.status != "pending":
        raise ValueError(f"Approval request has already been decided ({approval.status})")

    normalized = decision.strip().lower()
    if normalized not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'")

    now = datetime.now(UTC)
    approval.status = normalized
    approval.approver_id = context.user_id
    approval.decision_notes = decision_notes
    approval.decided_at = now
    db.flush()

    execution = get_tenant_scoped_record(
        db,
        ResponseExecution,
        approval.execution_id,
        context,
        resource_name="Response execution",
    )
    playbook = get_tenant_scoped_record(
        db,
        ResponsePlaybook,
        execution.playbook_id,
        context,
        resource_name="Response playbook",
    )

    pending_entry = next(
        (
            item
            for item in reversed(list(execution.execution_log or []))
            if item.get("approval_request_id") == str(approval.id)
        ),
        None,
    )

    if normalized == "rejected":
        execution.status = "rejected"
        execution.completed_at = now
        _append_execution_log(
            db,
            execution,
            {
                "step_index": pending_entry.get("step_index") if pending_entry else None,
                "step_name": (
                    pending_entry.get("step_name", approval.action_summary)
                    if pending_entry
                    else approval.action_summary
                ),
                "step_type": pending_entry.get("step_type", "approval_gate") if pending_entry else "approval_gate",
                "status": "rejected",
                "approval_request_id": str(approval.id),
                "completed_at": _utc_iso(),
                "details": {"decision_notes": decision_notes, "approver_email": context.email},
                "error": None,
            },
        )
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="response.approval.rejected",
            resource_type="approval_request",
            resource_id=str(approval.id),
            outcome="success",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
            details={"execution_id": str(execution.id), "decision_notes": decision_notes},
        )
        db.commit()
        return approval

    # Approved: execute the gated high-impact step, then continue remaining playbook steps if any.
    if pending_entry is not None and pending_entry.get("step_index") is not None:
        step_index = int(pending_entry["step_index"])
        steps = list(playbook.steps_json or [])
        if 0 <= step_index < len(steps):
            step = dict(steps[step_index])
        else:
            step = {"type": pending_entry.get("step_type", "custom")}
        runtime_ctx = dict((pending_entry.get("details") or {}).get("runtime_context") or {})
        try:
            exec_details = _execute_approved_high_impact_step(db, context, execution, step, runtime_ctx)
        except Exception as exc:
            execution.status = "failed"
            execution.completed_at = datetime.now(UTC)
            _append_execution_log(
                db,
                execution,
                {
                    "step_index": step_index,
                    "step_name": pending_entry.get("step_name"),
                    "step_type": pending_entry.get("step_type"),
                    "status": "failed",
                    "approval_request_id": str(approval.id),
                    "completed_at": _utc_iso(),
                    "details": {},
                    "error": str(exc),
                },
            )
            db.commit()
            return approval

        _append_execution_log(
            db,
            execution,
            {
                "step_index": step_index,
                "step_name": pending_entry.get("step_name"),
                "step_type": pending_entry.get("step_type"),
                "status": "completed",
                "approval_request_id": str(approval.id),
                "completed_at": _utc_iso(),
                "details": {**exec_details, "approved_by": context.email, "decision_notes": decision_notes},
                "error": None,
            },
        )
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="response.approval.approved",
            resource_type="approval_request",
            resource_id=str(approval.id),
            outcome="success",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
            details={"execution_id": str(execution.id), "step_index": step_index},
        )
        _run_steps_from_index(
            db,
            context,
            playbook,
            execution,
            start_index=step_index + 1,
            runtime_ctx=runtime_ctx,
        )
        return approval

    # AI-recommended approval request (not tied to a step_index in steps_json).
    _append_execution_log(
        db,
        execution,
        {
            "step_name": approval.action_summary,
            "step_type": "ai_recommended_action",
            "status": "completed",
            "approval_request_id": str(approval.id),
            "completed_at": _utc_iso(),
            "details": {"approved_by": context.email, "decision_notes": decision_notes},
            "error": None,
        },
    )
    still_pending = db.execute(
        scope_query_to_tenant(
            select(ApprovalRequest).where(
                ApprovalRequest.execution_id == execution.id,
                ApprovalRequest.status == "pending",
            ),
            ApprovalRequest,
            context.organization_id,
        )
    ).scalars().all()
    if not still_pending:
        execution.status = "completed"
        execution.completed_at = now
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="response.approval.approved",
        resource_type="approval_request",
        resource_id=str(approval.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"execution_id": str(execution.id)},
    )
    db.commit()
    return approval
