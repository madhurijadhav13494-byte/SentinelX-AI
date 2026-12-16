from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import TenantContext
from app.auth.rbac import require_permissions
from app.auth.tenants import get_tenant_scoped_record, scope_query_to_tenant
from app.core.validation import sanitize_text
from app.database import get_db
from app.response.models import ApprovalRequest, ResponseExecution, ResponsePlaybook
from app.response.playbooks import (
    APPROVED_SECURITY_TOOLS,
    decide_approval_request,
    trigger_playbook,
)

response_router = APIRouter(prefix="/response", tags=["response"])

ResponseReadContext = Annotated[TenantContext, Depends(require_permissions("incidents:read"))]
ResponseWriteContext = Annotated[TenantContext, Depends(require_permissions("incidents:write"))]
ApprovalDecideContext = Annotated[TenantContext, Depends(require_permissions("org:manage"))]


class PlaybookCreateRequest(BaseModel):
    """Request payload to create a configurable SOAR response playbook."""

    name: str = Field(min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    trigger_type: str = Field(default="manual", min_length=2, max_length=64)
    steps: list[dict[str, Any]] = Field(default_factory=list)
    is_active: bool = True
    requires_approval: bool = True


class PlaybookUpdateRequest(BaseModel):
    """Request payload to update an existing response playbook."""

    name: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    trigger_type: str | None = Field(default=None, min_length=2, max_length=64)
    steps: list[dict[str, Any]] | None = None
    is_active: bool | None = None
    requires_approval: bool | None = None


class PlaybookResponse(BaseModel):
    """Serialized response playbook definition."""

    id: uuid.UUID
    name: str
    description: str | None
    trigger_type: str
    steps: list[dict[str, Any]]
    is_active: bool
    requires_approval: bool
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class TriggerPlaybookRequest(BaseModel):
    """Request payload to trigger a response playbook."""

    incident_id: uuid.UUID | None = None
    runtime_context: dict[str, Any] = Field(default_factory=dict)


class ApprovalRequestDetail(BaseModel):
    """Serialized human approval request."""

    id: uuid.UUID
    execution_id: uuid.UUID
    requested_by_id: uuid.UUID | None
    approver_id: uuid.UUID | None
    action_summary: str
    status: str
    decision_notes: str | None
    decided_at: datetime | None
    expires_at: datetime | None
    created_at: datetime


class ResponseExecutionDetail(BaseModel):
    """Serialized playbook execution record with full step history."""

    id: uuid.UUID
    playbook_id: uuid.UUID
    incident_id: uuid.UUID | None
    triggered_by_id: uuid.UUID | None
    status: str
    execution_log: list[dict[str, Any]]
    approvals: list[ApprovalRequestDetail] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime | None
    created_at: datetime


class ApprovalDecisionRequest(BaseModel):
    """Request payload to approve or reject a pending high-impact action."""

    decision: Literal["approved", "rejected"]
    decision_notes: str | None = Field(default=None, max_length=2000)


def _serialize_playbook(pb: ResponsePlaybook) -> PlaybookResponse:
    return PlaybookResponse(
        id=pb.id,
        name=pb.name,
        description=pb.description,
        trigger_type=pb.trigger_type,
        steps=list(pb.steps_json or []),
        is_active=pb.is_active,
        requires_approval=pb.requires_approval,
        created_by_id=pb.created_by_id,
        created_at=pb.created_at,
        updated_at=pb.updated_at,
    )


def _serialize_approval(ar: ApprovalRequest) -> ApprovalRequestDetail:
    return ApprovalRequestDetail(
        id=ar.id,
        execution_id=ar.execution_id,
        requested_by_id=ar.requested_by_id,
        approver_id=ar.approver_id,
        action_summary=ar.action_summary,
        status=ar.status,
        decision_notes=ar.decision_notes,
        decided_at=ar.decided_at,
        expires_at=ar.expires_at,
        created_at=ar.created_at,
    )


def _serialize_execution(db: Session, ex: ResponseExecution, org_id: uuid.UUID) -> ResponseExecutionDetail:
    approvals = (
        db.execute(
            scope_query_to_tenant(
                select(ApprovalRequest).where(ApprovalRequest.execution_id == ex.id),
                ApprovalRequest,
                org_id,
            ).order_by(ApprovalRequest.created_at.asc())
        )
        .scalars()
        .all()
    )
    return ResponseExecutionDetail(
        id=ex.id,
        playbook_id=ex.playbook_id,
        incident_id=ex.incident_id,
        triggered_by_id=ex.triggered_by_id,
        status=ex.status,
        execution_log=list(ex.execution_log or []),
        approvals=[_serialize_approval(a) for a in approvals],
        started_at=ex.started_at,
        completed_at=ex.completed_at,
        created_at=ex.created_at,
    )


@response_router.get("/approved-tools", response_model=list[str])
def list_approved_tools(_context: ResponseReadContext) -> list[str]:
    """List approved security tool integrations available to playbooks."""
    return sorted(APPROVED_SECURITY_TOOLS)


@response_router.get("/playbooks", response_model=list[PlaybookResponse])
def list_playbooks(
    context: ResponseReadContext,
    db: Annotated[Session, Depends(get_db)],
    active_only: bool = Query(default=False),
) -> list[PlaybookResponse]:
    """List tenant-scoped response playbooks."""
    stmt = scope_query_to_tenant(select(ResponsePlaybook), ResponsePlaybook, context.organization_id)
    if active_only:
        stmt = stmt.where(ResponsePlaybook.is_active.is_(True))
    stmt = stmt.order_by(ResponsePlaybook.created_at.desc())
    rows = db.execute(stmt).scalars().all()
    return [_serialize_playbook(row) for row in rows]


@response_router.post("/playbooks", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED)
def create_playbook(
    payload: PlaybookCreateRequest,
    context: ResponseWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookResponse:
    """Create a configurable response playbook."""
    clean_name = sanitize_text(payload.name)
    existing = db.execute(
        scope_query_to_tenant(
            select(ResponsePlaybook).where(ResponsePlaybook.name == clean_name),
            ResponsePlaybook,
            context.organization_id,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Playbook with this name already exists")

    pb = ResponsePlaybook(
        organization_id=context.organization_id,
        name=clean_name,
        description=sanitize_text(payload.description) if payload.description else None,
        trigger_type=sanitize_text(payload.trigger_type),
        steps_json=payload.steps,
        is_active=payload.is_active,
        requires_approval=payload.requires_approval,
        created_by_id=context.user_id,
    )
    db.add(pb)
    db.flush()
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="response.playbook.created",
        resource_type="response_playbook",
        resource_id=str(pb.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"name": pb.name, "step_count": len(pb.steps_json)},
    )
    db.commit()
    db.refresh(pb)
    return _serialize_playbook(pb)


@response_router.get("/playbooks/{playbook_id}", response_model=PlaybookResponse)
def get_playbook(
    playbook_id: uuid.UUID,
    context: ResponseReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookResponse:
    """Get a single tenant-scoped response playbook."""
    pb = get_tenant_scoped_record(db, ResponsePlaybook, playbook_id, context, resource_name="Response playbook")
    return _serialize_playbook(pb)


@response_router.put("/playbooks/{playbook_id}", response_model=PlaybookResponse)
def update_playbook(
    playbook_id: uuid.UUID,
    payload: PlaybookUpdateRequest,
    context: ResponseWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> PlaybookResponse:
    """Update a tenant-scoped response playbook."""
    pb = get_tenant_scoped_record(db, ResponsePlaybook, playbook_id, context, resource_name="Response playbook")
    if payload.name is not None:
        pb.name = sanitize_text(payload.name)
    if payload.description is not None:
        pb.description = sanitize_text(payload.description)
    if payload.trigger_type is not None:
        pb.trigger_type = sanitize_text(payload.trigger_type)
    if payload.steps is not None:
        pb.steps_json = payload.steps
    if payload.is_active is not None:
        pb.is_active = payload.is_active
    if payload.requires_approval is not None:
        pb.requires_approval = payload.requires_approval

    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="response.playbook.updated",
        resource_type="response_playbook",
        resource_id=str(pb.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"name": pb.name},
    )
    db.commit()
    db.refresh(pb)
    return _serialize_playbook(pb)


@response_router.post("/playbooks/{playbook_id}/trigger", response_model=ResponseExecutionDetail)
def trigger_playbook_endpoint(
    playbook_id: uuid.UUID,
    payload: TriggerPlaybookRequest,
    context: ResponseWriteContext,
    db: Annotated[Session, Depends(get_db)],
) -> ResponseExecutionDetail:
    """Trigger a response playbook and return full execution history."""
    try:
        ex = trigger_playbook(
            db,
            context,
            playbook_id,
            incident_id=payload.incident_id,
            runtime_context=payload.runtime_context,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _serialize_execution(db, ex, context.organization_id)


@response_router.get("/executions", response_model=list[ResponseExecutionDetail])
def list_executions(
    context: ResponseReadContext,
    db: Annotated[Session, Depends(get_db)],
    incident_id: Annotated[uuid.UUID | None, Query()] = None,
    playbook_id: Annotated[uuid.UUID | None, Query()] = None,
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ResponseExecutionDetail]:
    """List tenant-scoped response playbook executions."""
    stmt = scope_query_to_tenant(select(ResponseExecution), ResponseExecution, context.organization_id)
    if incident_id is not None:
        stmt = stmt.where(ResponseExecution.incident_id == incident_id)
    if playbook_id is not None:
        stmt = stmt.where(ResponseExecution.playbook_id == playbook_id)
    if status_filter:
        stmt = stmt.where(ResponseExecution.status == status_filter)
    stmt = stmt.order_by(ResponseExecution.created_at.desc()).offset(offset).limit(limit)
    rows = db.execute(stmt).scalars().all()
    return [_serialize_execution(db, row, context.organization_id) for row in rows]


@response_router.get("/executions/{execution_id}", response_model=ResponseExecutionDetail)
def get_execution(
    execution_id: uuid.UUID,
    context: ResponseReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> ResponseExecutionDetail:
    """Retrieve a single response execution and its full step-by-step history."""
    ex = get_tenant_scoped_record(db, ResponseExecution, execution_id, context, resource_name="Response execution")
    return _serialize_execution(db, ex, context.organization_id)


@response_router.get("/approvals", response_model=list[ApprovalRequestDetail])
def list_approvals(
    context: ResponseReadContext,
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ApprovalRequestDetail]:
    """List tenant-scoped approval requests."""
    stmt = scope_query_to_tenant(select(ApprovalRequest), ApprovalRequest, context.organization_id)
    if status_filter:
        stmt = stmt.where(ApprovalRequest.status == status_filter)
    stmt = stmt.order_by(ApprovalRequest.created_at.desc()).offset(offset).limit(limit)
    rows = db.execute(stmt).scalars().all()
    return [_serialize_approval(row) for row in rows]


@response_router.post("/approvals/{approval_id}/decide", response_model=ApprovalRequestDetail)
def decide_approval_endpoint(
    approval_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    context: ApprovalDecideContext,
    db: Annotated[Session, Depends(get_db)],
) -> ApprovalRequestDetail:
    """Approve or reject a pending high-impact action approval request."""
    try:
        approval = decide_approval_request(
            db,
            context,
            approval_id,
            decision=payload.decision,
            decision_notes=sanitize_text(payload.decision_notes) if payload.decision_notes else None,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _serialize_approval(approval)
