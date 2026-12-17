from __future__ import annotations

from datetime import datetime
import re
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import (
    Organization,
    OrganizationMember,
    Role,
    TenantContext,
    User,
    UserSession,
    scope_query_to_tenant,
    utc_now,
)
from app.auth.rbac import get_current_context
from app.auth.register import AuthOrganizationSummary, AuthTokenResponse, AuthUserSummary
from app.auth.security import (
    create_access_token,
    create_refresh_token,
    generate_mfa_secret,
    get_totp_uri,
    verify_password,
    verify_totp_code,
)
from app.auth.tenants import CrossTenantAccessError, enforce_tenant_access
from app.core.crypto import decrypt_at_rest, encrypt_at_rest
from app.database import get_db


def _resolve_mfa_secret(stored_secret: str) -> str:
    """Decrypt an MFA secret stored at rest, with fallback for legacy plaintext values."""
    if stored_secret.startswith("v1:"):
        return decrypt_at_rest(stored_secret)
    return stored_secret

login_router = APIRouter(tags=["auth"])
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class LoginRequest(BaseModel):
    """User login payload with optional MFA code and device metadata."""

    email: str
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, max_length=12)
    organization_id: uuid.UUID | None = None
    device_name: str | None = Field(default=None, max_length=255)
    device_id: str | None = Field(default=None, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not EMAIL_REGEX.match(normalized):
            raise ValueError("Invalid email address")
        return normalized


class MfaSetupResponse(BaseModel):
    """MFA enrollment secret and provisioning URI."""

    secret: str
    otpauth_uri: str


class MfaVerifyRequest(BaseModel):
    """TOTP verification code payload."""

    code: str = Field(min_length=6, max_length=12)


class MfaStatusResponse(BaseModel):
    """MFA status confirmation."""

    mfa_enabled: bool


class SessionSummary(BaseModel):
    """Active or historical user session with device metadata."""

    id: uuid.UUID
    device_name: str | None = None
    device_id: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    is_revoked: bool
    is_current: bool
    last_activity_at: datetime
    expires_at: datetime
    created_at: datetime


class CurrentUserResponse(BaseModel):
    """Authenticated user, organization, and RBAC profile."""

    user: AuthUserSummary
    organization: AuthOrganizationSummary
    role: str
    permissions: list[str]
    session_id: uuid.UUID
    last_login_at: datetime | None = None
    last_active_at: datetime | None = None


@login_router.post("/login", response_model=AuthTokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> AuthTokenResponse:
    """Authenticate user credentials, verify MFA if enabled, and create a device session."""
    user = db.execute(select(User).where(User.email == payload.email)).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    if user.mfa_enabled:
        if not payload.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA code required",
                headers={"X-MFA-Required": "true"},
            )
        if not user.mfa_secret or not verify_totp_code(_resolve_mfa_secret(user.mfa_secret), payload.mfa_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid MFA code",
                headers={"X-MFA-Required": "true"},
            )

    membership_query = select(OrganizationMember).where(
        OrganizationMember.user_id == user.id,
        OrganizationMember.is_active.is_(True),
    )
    if payload.organization_id is not None:
        membership_query = membership_query.where(OrganizationMember.organization_id == payload.organization_id)

    membership = db.execute(membership_query).scalars().first()
    if membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User has no active organization membership",
        )

    organization = db.get(Organization, membership.organization_id)
    role = db.get(Role, membership.role_id)
    if organization is None or not organization.is_active or role is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization or role is unavailable",
        )

    now = utc_now()
    user.last_login_at = now
    user.last_active_at = now

    session_id = uuid.uuid4()
    refresh_token, refresh_jti, expires_at = create_refresh_token(
        user_id=user.id,
        organization_id=organization.id,
        session_id=session_id,
    )
    access_token = create_access_token(
        user_id=user.id,
        organization_id=organization.id,
        role=role.name,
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
        action="auth.login",
        resource_type="session",
        resource_id=str(session.id),
        outcome="success",
        actor_user_id=user.id,
        actor_email=user.email,
        actor_role=role.name,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        details={"device_name": session.device_name},
    )
    db.commit()

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        session_id=session.id,
        role=role.name,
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


@login_router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> MfaSetupResponse:
    """Generate a new TOTP secret for the authenticated user."""
    user = db.get(User, context.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    secret = generate_mfa_secret()
    user.mfa_secret = encrypt_at_rest(secret)
    db.commit()
    return MfaSetupResponse(secret=secret, otpauth_uri=get_totp_uri(secret, user.email))


@login_router.post("/mfa/verify", response_model=MfaStatusResponse)
def verify_and_enable_mfa(
    payload: MfaVerifyRequest,
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> MfaStatusResponse:
    """Verify a TOTP code and enable MFA for the authenticated user."""
    user = db.get(User, context.user_id)
    if user is None or not user.mfa_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA setup has not been initiated")

    if not verify_totp_code(_resolve_mfa_secret(user.mfa_secret), payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA verification code")

    user.mfa_enabled = True
    record_audit_event(
        db,
        organization_id=context.organization_id,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=str(user.id),
        outcome="success",
        actor_user_id=context.user_id,
        actor_email=context.email,
        actor_role=context.role,
    )
    db.commit()
    return MfaStatusResponse(mfa_enabled=True)


@login_router.post("/mfa/disable", response_model=MfaStatusResponse)
def disable_mfa(
    payload: MfaVerifyRequest,
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> MfaStatusResponse:
    """Verify current TOTP code and disable MFA for the authenticated user."""
    user = db.get(User, context.user_id)
    if user is None or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    if not verify_totp_code(_resolve_mfa_secret(user.mfa_secret), payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA verification code")

    user.mfa_enabled = False
    user.mfa_secret = None
    db.commit()
    return MfaStatusResponse(mfa_enabled=False)


@login_router.get("/sessions", response_model=list[SessionSummary])
def list_sessions(
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> list[SessionSummary]:
    """List sessions and device metadata for the authenticated user in their current tenant."""
    stmt = scope_query_to_tenant(
        select(UserSession).where(UserSession.user_id == context.user_id),
        UserSession,
        context.organization_id,
    ).order_by(UserSession.created_at.desc())
    sessions = db.execute(stmt).scalars().all()
    return [
        SessionSummary(
            id=session.id,
            device_name=session.device_name,
            device_id=session.device_id,
            ip_address=session.ip_address,
            user_agent=session.user_agent,
            is_revoked=session.is_revoked,
            is_current=session.id == context.session_id,
            last_activity_at=session.last_activity_at,
            expires_at=session.expires_at,
            created_at=session.created_at,
        )
        for session in sessions
    ]


@login_router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_session(
    session_id: uuid.UUID,
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> None:
    """Revoke a specific device session belonging to the authenticated user."""
    session = db.get(UserSession, session_id)
    if session is None or session.user_id != context.user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")

    try:
        enforce_tenant_access(session.organization_id, context.organization_id, resource_type="session")
    except CrossTenantAccessError as exc:
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="tenant.access.denied",
            resource_type="session",
            resource_id=str(session_id),
            outcome="denied",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
            commit=True,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    session.is_revoked = True
    session.revoked_at = utc_now()
    db.commit()


@login_router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> None:
    """Revoke the current authenticated session."""
    session = db.get(UserSession, context.session_id)
    if session is not None and not session.is_revoked:
        session.is_revoked = True
        session.revoked_at = utc_now()
        record_audit_event(
            db,
            organization_id=context.organization_id,
            action="auth.logout",
            resource_type="session",
            resource_id=str(context.session_id),
            outcome="success",
            actor_user_id=context.user_id,
            actor_email=context.email,
            actor_role=context.role,
        )
        db.commit()


@login_router.get("/me", response_model=CurrentUserResponse)
def get_me(
    context: Annotated[TenantContext, Depends(get_current_context)],
    db: Annotated[Session, Depends(get_db)],
) -> CurrentUserResponse:
    """Return the authenticated user's profile, tenant organization, role, and activity timestamps."""
    user = db.get(User, context.user_id)
    organization = db.get(Organization, context.organization_id)
    if user is None or organization is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User or organization not found")

    return CurrentUserResponse(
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
        role=context.role,
        permissions=sorted(context.permissions),
        session_id=context.session_id,
        last_login_at=user.last_login_at,
        last_active_at=user.last_active_at,
    )
