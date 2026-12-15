from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
import uuid
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Select,
    String,
    Table,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, Session, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


ROLE_SUPER_ADMIN = "Super Admin"
ROLE_SECURITY_ADMIN = "Security Admin"
ROLE_SOC_ANALYST = "SOC Analyst"
ROLE_SECURITY_ENGINEER = "Security Engineer"
ROLE_AUDITOR = "Auditor"

ALL_ROLES: tuple[str, ...] = (
    ROLE_SUPER_ADMIN,
    ROLE_SECURITY_ADMIN,
    ROLE_SOC_ANALYST,
    ROLE_SECURITY_ENGINEER,
    ROLE_AUDITOR,
)

ROLE_PERMISSIONS: dict[str, tuple[str, ...]] = {
    ROLE_SUPER_ADMIN: (
        "org:read",
        "org:manage",
        "users:read",
        "users:manage",
        "roles:assign",
        "events:read",
        "events:write",
        "incidents:read",
        "incidents:write",
        "assets:read",
        "assets:write",
        "rules:write",
        "audit:read",
    ),
    ROLE_SECURITY_ADMIN: (
        "org:read",
        "org:manage",
        "users:read",
        "users:manage",
        "roles:assign",
        "events:read",
        "events:write",
        "incidents:read",
        "incidents:write",
        "assets:read",
        "assets:write",
        "rules:write",
        "audit:read",
    ),
    ROLE_SOC_ANALYST: (
        "events:read",
        "events:write",
        "incidents:read",
        "incidents:write",
        "assets:read",
    ),
    ROLE_SECURITY_ENGINEER: (
        "events:read",
        "events:write",
        "incidents:read",
        "assets:read",
        "assets:write",
        "rules:write",
    ),
    ROLE_AUDITOR: (
        "org:read",
        "events:read",
        "incidents:read",
        "assets:read",
        "audit:read",
    ),
}

ROLE_DESCRIPTIONS: dict[str, str] = {
    ROLE_SUPER_ADMIN: "Platform-wide super administrator with full access across all capabilities.",
    ROLE_SECURITY_ADMIN: "Organization security administrator managing users, roles, and security operations.",
    ROLE_SOC_ANALYST: "Security Operations Center analyst triaging events and managing incidents.",
    ROLE_SECURITY_ENGINEER: "Security engineer managing detection rules, pipelines, and monitored assets.",
    ROLE_AUDITOR: "Read-only compliance and audit reviewer.",
}


role_permissions = Table(
    "role_permissions",
    Base.metadata,
    Column("role_id", Uuid(as_uuid=True), ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    Column("permission_id", Uuid(as_uuid=True), ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
)


class TenantScopedMixin:
    """Mixin for ORM models isolated by organization_id."""

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )


@dataclass(frozen=True)
class TenantContext:
    """Authenticated request context bound to a single tenant organization."""

    user_id: uuid.UUID
    organization_id: uuid.UUID
    role: str
    permissions: frozenset[str]
    session_id: uuid.UUID
    email: str


def scope_query_to_tenant(stmt: Select[Any], model: type[Any], organization_id: uuid.UUID) -> Select[Any]:
    """Restrict a SQLAlchemy select statement to the given tenant organization."""
    return stmt.where(model.organization_id == organization_id)


def enforce_tenant_access(resource_organization_id: uuid.UUID, current_organization_id: uuid.UUID) -> None:
    """Raise PermissionError when accessing a resource belonging to another tenant."""
    if resource_organization_id != current_organization_id:
        raise PermissionError("Cross-tenant access is forbidden")


class Organization(Base):
    """Multi-tenant organization entity."""

    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    members: Mapped[list[OrganizationMember]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
    )


class User(Base):
    """Platform user account."""

    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mfa_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_active_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )

    memberships: Mapped[list[OrganizationMember]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    sessions: Mapped[list[UserSession]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class Permission(Base):
    """Fine-grained RBAC permission."""

    __tablename__ = "permissions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    code: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)

    roles: Mapped[list[Role]] = relationship(
        secondary=role_permissions,
        back_populates="permissions",
    )


class Role(Base):
    """RBAC role entity."""

    __tablename__ = "roles"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_system: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    permissions: Mapped[list[Permission]] = relationship(
        secondary=role_permissions,
        back_populates="roles",
    )
    members: Mapped[list[OrganizationMember]] = relationship(back_populates="role")


class OrganizationMember(TenantScopedMixin, Base):
    """Tenant-scoped membership linking a user, organization, and role."""

    __tablename__ = "organization_members"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_organization_members_org_user"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    role_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="RESTRICT"),
        index=True,
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    organization: Mapped[Organization] = relationship(back_populates="members")
    user: Mapped[User] = relationship(back_populates="memberships")
    role: Mapped[Role] = relationship(back_populates="members")


class UserSession(TenantScopedMixin, Base):
    """Tenant-scoped authenticated user session and device metadata."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    refresh_token_jti: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    device_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    device_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    organization: Mapped[Organization] = relationship(back_populates="sessions")
    user: Mapped[User] = relationship(back_populates="sessions")


def seed_default_roles_and_permissions(db: Session) -> dict[str, Role]:
    """Idempotently create the five canonical RBAC roles and their permissions."""
    all_codes = sorted({code for codes in ROLE_PERMISSIONS.values() for code in codes})
    existing_perms = {
        perm.code: perm
        for perm in db.query(Permission).filter(Permission.code.in_(all_codes)).all()
    }

    for code in all_codes:
        if code not in existing_perms:
            perm = Permission(code=code, description=f"Permission: {code}")
            db.add(perm)
            existing_perms[code] = perm

    db.flush()

    existing_roles = {
        role.name: role
        for role in db.query(Role).filter(Role.name.in_(ALL_ROLES)).all()
    }

    for role_name in ALL_ROLES:
        role = existing_roles.get(role_name)
        if role is None:
            role = Role(
                name=role_name,
                description=ROLE_DESCRIPTIONS[role_name],
                is_system=True,
            )
            db.add(role)
            existing_roles[role_name] = role
        role.permissions = [existing_perms[code] for code in ROLE_PERMISSIONS[role_name]]

    db.flush()
    return existing_roles
