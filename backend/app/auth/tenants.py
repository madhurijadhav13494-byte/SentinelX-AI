from __future__ import annotations

from typing import Annotated, Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import (
    Organization,
    OrganizationMember,
    TenantContext,
    enforce_tenant_access as _base_enforce_tenant_access,
    scope_query_to_tenant as _base_scope_query_to_tenant,
)
from app.auth.rbac import get_current_context, require_permissions
from app.core.validation import sanitize_text
from app.database import get_db

tenants_router = APIRouter(prefix="/tenants", tags=["tenants"])


class CrossTenantAccessError(PermissionError):
    """Raised when an operation attempts to access or mutate another tenant's data."""


def scope_query_to_tenant(stmt: Select[Any], model: type[Any], organization_id: uuid.UUID) -> Select[Any]:
    """Restrict a SQLAlchemy select statement to the given tenant organization."""
    return _base_scope_query_to_tenant(stmt, model, organization_id)


def enforce_tenant_access(
    resource_organization_id: uuid.UUID,
    current_organization_id: uuid.UUID,
    *,
    resource_type: str = "resource",
) -> None:
    """Raise CrossTenantAccessError when accessing a resource owned by another tenant."""
    try:
        _base_enforce_tenant_access(resource_organization_id, current_organization_id)
    except PermissionError as exc:
        raise CrossTenantAccessError(
            f"Cross-tenant access to {resource_type} is forbidden"
        ) from exc


def assert_tenant_access(
    resource_organization_id: uuid.UUID,
    context: TenantContext,
    *,
    resource_type: str = "resource",
) -> None:
    """Enforce tenant isolation in HTTP handlers, raising HTTP 403 on cross-tenant access."""
    try:
        enforce_tenant_access(
            resource_organization_id,
            context.organization_id,
            resource_type=resource_type,
        )
    except CrossTenantAccessError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc


def get_tenant_scoped_record[TModel](
    db: Session,
    model: type[TModel],
    record_id: uuid.UUID,
    context: TenantContext,
    *,
    resource_name: str = "resource",
) -> TModel:
    """Fetch a record by primary key and deny cross-tenant access with HTTP 403."""
    record = db.get(model, record_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{resource_name} not found",
        )
    record_org_id = getattr(record, "organization_id", None)
    if record_org_id is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"{resource_name} is not tenant-scoped",
        )
    assert_tenant_access(record_org_id, context, resource_type=resource_name)
    return record


def verify_tenant_header_isolation(
    request: Request,
    context: Annotated[TenantContext, Depends(get_current_context)],
) -> TenantContext:
    """Deny requests whose X-Organization-ID or X-Tenant-ID header targets another tenant."""
    requested_tenant = (
        request.headers.get("x-organization-id")
        or request.headers.get("x-tenant-id")
        or request.query_params.get("organization_id")
    )
    if requested_tenant:
        try:
            requested_uuid = uuid.UUID(requested_tenant.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid tenant identifier",
            ) from exc
        assert_tenant_access(requested_uuid, context, resource_type="organization")
    return context


class TenantSummaryResponse(BaseModel):
    """Tenant organization details visible only to members of that tenant."""

    id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    member_count: int


class TenantUpdateRequest(BaseModel):
    """Request to update the current tenant organization's display name."""

    name: str = Field(min_length=2, max_length=255)


OrgManageContext = Annotated[TenantContext, Depends(require_permissions("org:manage"))]


@tenants_router.get("/current", response_model=TenantSummaryResponse)
def get_current_tenant(
    context: Annotated[TenantContext, Depends(verify_tenant_header_isolation)],
    db: Annotated[Session, Depends(get_db)],
) -> TenantSummaryResponse:
    """Return the authenticated user's own tenant organization."""
    organization = db.get(Organization, context.organization_id)
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    stmt = scope_query_to_tenant(
        select(OrganizationMember),
        OrganizationMember,
        context.organization_id,
    )
    members = db.execute(stmt).scalars().all()
    return TenantSummaryResponse(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        is_active=organization.is_active,
        member_count=len(members),
    )


@tenants_router.get("/{tenant_id}", response_model=TenantSummaryResponse)
def get_tenant_by_id(
    tenant_id: uuid.UUID,
    context: Annotated[TenantContext, Depends(verify_tenant_header_isolation)],
    db: Annotated[Session, Depends(get_db)],
) -> TenantSummaryResponse:
    """Return tenant details only if tenant_id matches the caller's tenant; otherwise 403."""
    assert_tenant_access(tenant_id, context, resource_type="organization")

    organization = db.get(Organization, tenant_id)
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    stmt = scope_query_to_tenant(
        select(OrganizationMember),
        OrganizationMember,
        context.organization_id,
    )
    members = db.execute(stmt).scalars().all()
    return TenantSummaryResponse(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        is_active=organization.is_active,
        member_count=len(members),
    )


@tenants_router.patch("/current", response_model=TenantSummaryResponse)
def update_current_tenant(
    payload: TenantUpdateRequest,
    context: OrgManageContext,
    db: Annotated[Session, Depends(get_db)],
) -> TenantSummaryResponse:
    """Update the authenticated caller's own tenant organization."""
    organization = db.get(Organization, context.organization_id)
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    organization.name = sanitize_text(payload.name, max_length=255, escape_html=False)
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="org.updated",
        resource_type="organization",
        resource_id=str(organization.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"name": organization.name},
    )
    db.commit()
    db.refresh(organization)

    stmt = scope_query_to_tenant(
        select(OrganizationMember),
        OrganizationMember,
        context.organization_id,
    )
    members = db.execute(stmt).scalars().all()
    return TenantSummaryResponse(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        is_active=organization.is_active,
        member_count=len(members),
    )
