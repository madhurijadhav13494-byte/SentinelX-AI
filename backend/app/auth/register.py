from __future__ import annotations

import re
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import (
    ROLE_SECURITY_ADMIN,
    ROLE_SUPER_ADMIN,
    Organization,
    OrganizationMember,
    User,
    UserSession,
    seed_default_roles_and_permissions,
    utc_now,
)
from app.auth.security import (
    ACCESS_TOKEN_TTL_SECONDS,
    create_access_token,
    create_refresh_token,
    hash_password,
)
from app.core.validation import sanitize_text
from app.database import get_db

register_router = APIRouter(tags=["auth"])
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "org"


class RegisterRequest(BaseModel):
    """User and organization registration payload."""

    email: str
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=1, max_length=255)
    organization_name: str | None = Field(default=None, min_length=1, max_length=255)
    organization_slug: str | None = Field(default=None, min_length=1, max_length=128)
    device_name: str | None = Field(default=None, max_length=255)
    device_id: str | None = Field(default=None, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_REGEX.match(normalized):
            raise ValueError("Invalid email address")
        return normalized


class AuthUserSummary(BaseModel):
    """Authenticated user details returned on auth responses."""

    id: uuid.UUID
    email: str
    full_name: str
    mfa_enabled: bool


class AuthOrganizationSummary(BaseModel):
    """Authenticated organization details returned on auth responses."""

    id: uuid.UUID
    name: str
    slug: str


class AuthTokenResponse(BaseModel):
    """JWT access and refresh token response."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = ACCESS_TOKEN_TTL_SECONDS
    session_id: uuid.UUID
    role: str
    user: AuthUserSummary
    organization: AuthOrganizationSummary


@register_router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AuthTokenResponse:
    """Register a new user and tenant organization, returning JWT access and refresh tokens."""
    existing_user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    roles_by_name = seed_default_roles_and_permissions(db)
    user_count = db.execute(select(func.count(User.id))).scalar_one()
    assigned_role_name = ROLE_SUPER_ADMIN if user_count == 0 else ROLE_SECURITY_ADMIN
    assigned_role = roles_by_name[assigned_role_name]

    org_name = sanitize_text(
        payload.organization_name or f"{payload.full_name}'s Organization",
        max_length=255,
        escape_html=False,
    )
    base_slug = _slugify(payload.organization_slug or org_name)
    slug = base_slug
    if db.execute(select(Organization).where(Organization.slug == slug)).scalar_one_or_none() is not None:
        slug = f"{base_slug}-{uuid.uuid4().hex[:6]}"

    now = utc_now()
    organization = Organization(name=org_name, slug=slug, is_active=True)
    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        full_name=sanitize_text(payload.full_name, max_length=255, escape_html=False),
        is_active=True,
        is_verified=False,
        mfa_enabled=False,
        last_login_at=now,
        last_active_at=now,
    )
    db.add(organization)
    db.add(user)
    db.flush()

    membership = OrganizationMember(
        organization_id=organization.id,
        user_id=user.id,
        role_id=assigned_role.id,
        is_active=True,
    )
    db.add(membership)

    session_id = uuid.uuid4()
    refresh_token, refresh_jti, expires_at = create_refresh_token(
        user_id=user.id,
        organization_id=organization.id,
        session_id=session_id,
    )
    access_token = create_access_token(
        user_id=user.id,
        organization_id=organization.id,
        role=assigned_role.name,
        session_id=session_id,
        email=user.email,
    )

    session = UserSession(
        id=session_id,
        organization_id=organization.id,
        user_id=user.id,
        refresh_token_jti=refresh_jti,
        device_name=payload.device_name or "Web Client",
        device_id=payload.device_id,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        is_revoked=False,
        last_activity_at=now,
        expires_at=expires_at,
    )
    db.add(session)
    record_audit_event(
        db,
        organization_id=organization.id,
        action="auth.register",
        resource_type="user",
        resource_id=str(user.id),
        outcome="success",
        actor_user_id=user.id,
        actor_email=user.email,
        actor_role=assigned_role.name,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        details={"organization_slug": organization.slug},
    )
    db.commit()

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        session_id=session.id,
        role=assigned_role.name,
        user=AuthUserSummary(
            id=user.id,
            email=user.email,
            full_name=user.full_name,
            mfa_enabled=user.mfa_enabled,
        ),
        organization=AuthOrganizationSummary(
            id=organization.id,
            name=organization.name,
            slug=organization.slug,
        ),
    )
