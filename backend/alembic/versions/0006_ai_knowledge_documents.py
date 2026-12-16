"""Add ai_knowledge_documents table for RAG retrieval.

Revision ID: 0006_ai_knowledge_documents
Revises: 0005_incident_history_and_rca
Create Date: 2026-12-16 10:00:00.000000
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0006_ai_knowledge_documents"
down_revision: str | Sequence[str] | None = "0005_incident_history_and_rca"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_knowledge_documents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "organization_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("embedding", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ai_knowledge_documents_organization_id", "ai_knowledge_documents", ["organization_id"])
    op.create_index("ix_ai_knowledge_documents_source_type", "ai_knowledge_documents", ["source_type"])
    op.create_index("ix_ai_knowledge_documents_source_id", "ai_knowledge_documents", ["source_id"])


def downgrade() -> None:
    op.drop_table("ai_knowledge_documents")
