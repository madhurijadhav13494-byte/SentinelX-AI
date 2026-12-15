from __future__ import annotations

from datetime import datetime
from typing import Any
import uuid

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.models import TenantScopedMixin, utc_now
from app.database import Base

VALID_TECHNIQUES: tuple[str, ...] = (
    "brute_force",
    "suspicious_login",
    "unusual_network",
    "privilege_escalation",
    "suspicious_file_process",
    "custom",
)

VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


class DetectionRule(TenantScopedMixin, Base):
    """Configurable tenant-scoped threat detection rule."""

    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_detection_rules_org_name"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    technique: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="medium", index=True, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    condition_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    mitre_tactic: Mapped[str | None] = mapped_column(String(128), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )
