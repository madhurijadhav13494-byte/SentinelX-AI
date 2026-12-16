from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.logger import record_audit_event
from app.auth.models import Organization, OrganizationMember, Role, User, UserSession, utc_now
from app.auth.register import AuthOrganizationSummary, AuthTokenResponse, AuthUserSummary
from app.auth.security import TokenError, create_access_token, create_refresh_token, decode_token
from app.database import get_db

refresh_router = APIRouter(tags=["auth"])


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


class RefreshTokenRequest(BaseModel):
    """Refresh token rotation request."""

    refresh_token: str = Field(min_length=1)


@refresh_router.post("/refresh", response_model=AuthTokenResponse)
def refresh_tokens(
    payload: RefreshTokenRequest,
    db: Annotated[Session, Depends(get_db)],
) -> AuthTokenResponse:
    """Validate and rotate a refresh token, returning a fresh access and refresh token pair."""
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
        user_id = uuid.UUID(str(claims["sub"]))
        organization_id = uuid.UUID(str(claims["org_id"]))
        session_id = uuid.UUID(str(claims["sid"]))
        token_jti = str(claims["jti"])
    except (TokenError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired refresh token: {exc}",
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
        )

    if session.refresh_token_jti != token_jti:
        session.is_revoked = True
        session.revoked_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected; session revoked",
        )

    user = db.get(User, user_id)
    organization = db.get(Organization, organization_id)
    membership = db.execute(
        select(OrganizationMember).where(
            OrganizationMember.user_id == user_id,
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if user is None or not user.is_active or organization is None or not organization.is_active or membership is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User or organization membership is inactive",
        )

    role = db.get(Role, membership.role_id)
    if role is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Assigned role not found")

    new_refresh_token, new_jti, new_expires_at = create_refresh_token(
        user_id=user.id,
        organization_id=organization.id,
        session_id=session.id,
    )
    new_access_token = create_access_token(
        user_id=user.id,
        organization_id=organization.id,
        role=role.name,
        session_id=session.id,
        email=user.email,
    )

    session.refresh_token_jti = new_jti
    session.expires_at = new_expires_at
    session.last_activity_at = now
    user.last_active_at = now
    record_audit_event(
        db,
        organization_id=organization.id,
        action="auth.refresh",
        resource_type="session",
        resource_id=str(session.id),
        outcome="success",
        actor_user_id=user.id,
        actor_email=user.email,
        actor_role=role.name,
    )
    db.commit()

    return AuthTokenResponse(
        access_token=new_access_token,
        refresh_token=new_refresh_token,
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
