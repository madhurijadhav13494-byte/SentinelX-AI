from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
import re
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event, track_user_activity
from app.auth.models import (
    ALL_ROLES,
    ROLE_PERMISSIONS,
    Organization,
    OrganizationMember,
    Role,
    TenantContext,
    User,
    UserSession,
    scope_query_to_tenant,
    seed_default_roles_and_permissions,
    utc_now,
)
from app.auth.security import TokenError, decode_token, hash_password
from app.database import get_db

bearer_scheme = HTTPBearer(auto_error=False)
rbac_router = APIRouter(tags=["rbac"])

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def get_current_context(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> TenantContext:
    """Validate Bearer JWT access token and return the tenant-scoped auth context."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_token(credentials.credentials, expected_type="access")
        user_id = uuid.UUID(str(payload["sub"]))
        organization_id = uuid.UUID(str(payload["org_id"]))
        session_id = uuid.UUID(str(payload["sid"]))
    except (TokenError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired access token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    session = db.get(UserSession, session_id)
    now = utc_now()
    if (
        session is None
        or session.user_id != user_id
        or session.organization_id != organization_id
        or session.is_revoked
        or _ensure_utc(session.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is revoked or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.get(User, user_id)
    organization = db.get(Organization, organization_id)
    member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user_id,
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.is_active.is_(True),
        )
    ).scalar_one_or_none()

    if user is None or not user.is_active or organization is None or not organization.is_active or member is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User or organization membership is inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )

    role = db.get(Role, member.role_id)
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Assigned role not found",
        )

    track_user_activity(db, user_id=user.id, session_id=session.id)
    db.commit()

    perm_codes = {perm.code for perm in role.permissions}
    if not perm_codes:
        perm_codes = set(ROLE_PERMISSIONS.get(role.name, ()))

    return TenantContext(
        user_id=user.id,
        organization_id=organization.id,
        role=role.name,
        permissions=frozenset(perm_codes),
        session_id=session.id,
        email=user.email,
    )


def require_roles(*allowed_roles: str) -> Callable[[TenantContext], TenantContext]:
    """Enforce that the authenticated user holds one of the allowed RBAC roles."""
    allowed = set(allowed_roles)

    def _dependency(context: Annotated[TenantContext, Depends(get_current_context)]) -> TenantContext:
        if context.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{context.role}' is not authorized for this operation",
            )
        return context

    return _dependency


def require_permissions(*required_permissions: str) -> Callable[[TenantContext], TenantContext]:
    """Enforce that the authenticated user holds all required permissions."""
    required = set(required_permissions)

    def _dependency(context: Annotated[TenantContext, Depends(get_current_context)]) -> TenantContext:
        missing = required - context.permissions
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permissions: {', '.join(sorted(missing))}",
            )
        return context

    return _dependency


class RoleSummary(BaseModel):
    """Public representation of an RBAC role and its permissions."""

    name: str
    description: str | None = None
    permissions: list[str]


class OrganizationMemberResponse(BaseModel):
    """Organization member summary."""

    user_id: uuid.UUID
    email: str
    full_name: str
    role: str
    is_active: bool


class OrganizationOverviewResponse(BaseModel):
    """Current tenant organization overview."""

    id: uuid.UUID
    name: str
    slug: str
    members: list[OrganizationMemberResponse]


class AddMemberRequest(BaseModel):
    """Request to add or provision a user into the current tenant organization."""

    email: str
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=8, max_length=128)
    role: str

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_REGEX.match(normalized):
            raise ValueError("Invalid email address")
        return normalized

    @field_validator("role")
    @classmethod
    def validate_role(cls, value: str) -> str:
        if value not in ALL_ROLES:
            raise ValueError(f"Role must be one of: {', '.join(ALL_ROLES)}")
        return value


@rbac_router.get("/roles", response_model=list[RoleSummary])
def list_roles(
    _context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> list[RoleSummary]:
    """Return the five canonical RBAC roles and their permissions."""
    roles_by_name = seed_default_roles_and_permissions(db)
    db.commit()
    return [
        RoleSummary(
            name=name,
            description=roles_by_name[name].description,
            permissions=sorted(ROLE_PERMISSIONS[name]),
        )
        for name in ALL_ROLES
    ]


OrgReadContext = Annotated[TenantContext, Depends(require_permissions("org:read"))]
UserManageContext = Annotated[TenantContext, Depends(require_permissions("users:manage", "roles:assign"))]


@rbac_router.get("/organization", response_model=OrganizationOverviewResponse)
def get_organization_overview(
    context: OrgReadContext,
    db: Annotated[Session, Depends(get_db)],
) -> OrganizationOverviewResponse:
    """Return the current tenant organization and its members."""
    organization = db.get(Organization, context.organization_id)
    if organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")

    stmt = scope_query_to_tenant(
        select(OrganizationMember),
        OrganizationMember,
        context.organization_id,
    )
    members = db.execute(stmt).scalars().all()
    member_responses = [
        OrganizationMemberResponse(
            user_id=member.user.id,
            email=member.user.email,
            full_name=member.user.full_name,
            role=member.role.name,
            is_active=member.is_active,
        )
        for member in members
    ]
    return OrganizationOverviewResponse(
        id=organization.id,
        name=organization.name,
        slug=organization.slug,
        members=member_responses,
    )


@rbac_router.post(
    "/organization/members",
    response_model=OrganizationMemberResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_organization_member(
    payload: AddMemberRequest,
    context: UserManageContext,
    db: Annotated[Session, Depends(get_db)],
) -> OrganizationMemberResponse:
    """Add a new or existing user to the current tenant organization with a specified role."""
    roles_by_name = seed_default_roles_and_permissions(db)
    role = roles_by_name[payload.role]

    user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if user is None:
        user = User(
            email=payload.email,
            password_hash=hash_password(payload.password),
            full_name=payload.full_name,
            is_active=True,
            is_verified=True,
        )
        db.add(user)
        db.flush()

    existing_member = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.organization_id == context.organization_id,
            OrganizationMember.user_id == user.id,
        )
    ).scalar_one_or_none()

    if existing_member is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this organization",
        )

    member = OrganizationMember(
        organization_id=context.organization_id,
        user_id=user.id,
        role_id=role.id,
        is_active=True,
    )
    db.add(member)
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="org.member.added",
        resource_type="organization_member",
        resource_id=str(user.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
        details={"member_email": user.email, "assigned_role": role.name},
    )
    db.commit()

    return OrganizationMemberResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=role.name,
        is_active=member.is_active,
    )
