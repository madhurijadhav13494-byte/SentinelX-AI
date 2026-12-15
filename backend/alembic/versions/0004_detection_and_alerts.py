"""Add detection_rules and security_alerts tables for threat detection and alerting.

Revision ID: 0004_detection_and_alerts
Revises: 0003_full_domain_schema
Create Date: 2026-12-15 13:00:00.000000
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0004_detection_and_alerts"
down_revision: str | Sequence[str] | None = "0003_full_domain_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "detection_rules",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "organization_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("technique", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("condition_json", sa.JSON(), nullable=False),
        sa.Column("mitre_tactic", sa.String(length=128), nullable=True),
        sa.Column("mitre_technique", sa.String(length=64), nullable=True),
        sa.Column(
            "created_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "name", name="uq_detection_rules_org_name"),
    )
    op.create_index("ix_detection_rules_organization_id", "detection_rules", ["organization_id"])
    op.create_index("ix_detection_rules_technique", "detection_rules", ["technique"])
    op.create_index("ix_detection_rules_severity", "detection_rules", ["severity"])
    op.create_index("ix_detection_rules_is_enabled", "detection_rules", ["is_enabled"])
    op.create_index("ix_detection_rules_created_by_id", "detection_rules", ["created_by_id"])

    op.create_table(
        "security_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "organization_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "rule_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("detection_rules.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "event_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("security_events.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "asset_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("detection_source", sa.String(length=64), nullable=False),
        sa.Column("technique", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=True),
        sa.Column("actor", sa.String(length=255), nullable=True),
        sa.Column("explainability", sa.JSON(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_alerts_organization_id", "security_alerts", ["organization_id"])
    op.create_index("ix_security_alerts_rule_id", "security_alerts", ["rule_id"])
    op.create_index("ix_security_alerts_event_id", "security_alerts", ["event_id"])
    op.create_index("ix_security_alerts_asset_id", "security_alerts", ["asset_id"])
    op.create_index("ix_security_alerts_detection_source", "security_alerts", ["detection_source"])
    op.create_index("ix_security_alerts_technique", "security_alerts", ["technique"])
    op.create_index("ix_security_alerts_severity", "security_alerts", ["severity"])
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"])
    op.create_index("ix_security_alerts_source_ip", "security_alerts", ["source_ip"])
    op.create_index("ix_security_alerts_destination_ip", "security_alerts", ["destination_ip"])
    op.create_index("ix_security_alerts_actor", "security_alerts", ["actor"])
    op.create_index("ix_security_alerts_detected_at", "security_alerts", ["detected_at"])
    op.create_index("ix_security_alerts_org_detected", "security_alerts", ["organization_id", "detected_at"])
    op.create_index("ix_security_alerts_org_severity", "security_alerts", ["organization_id", "severity"])
    op.create_index("ix_security_alerts_org_status", "security_alerts", ["organization_id", "status"])


def downgrade() -> None:
    op.drop_table("security_alerts")
    op.drop_table("detection_rules")
