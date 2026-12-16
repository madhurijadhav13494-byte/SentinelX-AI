from __future__ import annotations

from datetime import datetime
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import verify_audit_chain
from app.audit.models import AuditLog
from app.auth.models import TenantContext, scope_query_to_tenant
from app.auth.rbac import get_current_context, require_permissions
from app.database import get_db

audit_router = APIRouter(prefix="/audit", tags=["audit"])


class AuditLogEntryResponse(BaseModel):
    """Serialized tamper-evident audit log entry."""

    id: uuid.UUID
    organization_id: uuid.UUID
    actor_user_id: uuid.UUID | None = None
    actor_email: str | None = None
    actor_role: str | None = None
    action: str
    resource_type: str
    resource_id: str | None = None
    outcome: str
    ip_address: str | None = None
    sequence_number: int
    previous_hash: str
    record_hash: str
    created_at: datetime


class AuditChainVerifyResponse(BaseModel):
    """Result of verifying a tenant's audit hash chain."""

    organization_id: uuid.UUID
    valid: bool
    total_records: int
    error: str | None = None


AuditReadContext = Annotated[TenantContext, Depends(require_permissions("audit:read"))]


@audit_router.get("/logs", response_model=list[AuditLogEntryResponse])
def list_audit_logs(
    context: AuditReadContext,
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[AuditLogEntryResponse]:
    """Return tamper-evident audit logs scoped to the caller's tenant organization."""
    stmt = (
        scope_query_to_tenant(select(AuditLog), AuditLog, context.organization_id)
        .order_by(AuditLog.sequence_number.desc())
        .offset(offset)
        .limit(limit)
    )
    rows = db.execute(stmt).scalars().all()
    return [
        AuditLogEntryResponse(
            id=row.id,
            organization_id=row.organization_id,
            actor_user_id=row.actor_user_id,
            actor_email=row.actor_email,
            actor_role=row.actor_role,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            ip_address=row.ip_address,
            sequence_number=row.sequence_number,
            previous_hash=row.previous_hash,
            record_hash=row.record_hash,
            created_at=row.created_at,
        )
        for row in rows
    ]


@audit_router.get("/verify", response_model=AuditChainVerifyResponse)
def verify_tenant_audit_logs(
    context: AuditReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> AuditChainVerifyResponse:
    """Verify hash-chain integrity of all audit records for the caller's tenant."""
    valid, total, error = verify_audit_chain(db, context.organization_id)
    return AuditChainVerifyResponse(
        organization_id=context.organization_id,
        valid=valid,
        total_records=total,
        error=error,
    )


@audit_router.get("/activity", response_model=list[AuditLogEntryResponse])
def list_my_activity(
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=25, ge=1, le=100),
) -> list[AuditLogEntryResponse]:
    """Return the authenticated user's own activity trail within their tenant."""
    stmt = (
        scope_query_to_tenant(
            select(AuditLog).where(AuditLog.actor_user_id == context.user_id),
            AuditLog,
            context.organization_id,
        )
        .order_by(AuditLog.sequence_number.desc())
        .limit(limit)
    )
    rows = db.execute(stmt).scalars().all()
    return [
        AuditLogEntryResponse(
            id=row.id,
            organization_id=row.organization_id,
            actor_user_id=row.actor_user_id,
            actor_email=row.actor_email,
            actor_role=row.actor_role,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            ip_address=row.ip_address,
            sequence_number=row.sequence_number,
            previous_hash=row.previous_hash,
            record_hash=row.record_hash,
            created_at=row.created_at,
        )
        for row in rows
    ]
