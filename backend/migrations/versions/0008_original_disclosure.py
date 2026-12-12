"""Require an explicit per-upload policy and record original access decisions."""

from alembic import op
import sqlalchemy as sa


revision = "0008_original_disclosure"
down_revision = "0007_wrapping_key_version"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("evidence_uploads", sa.Column("original_access_enabled", sa.Boolean(), nullable=False, server_default="false"))
    op.create_table(
        "evidence_access_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("upload_id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("action", sa.String(24), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False),
    )
    op.create_index("ix_evidence_access_target_created", "evidence_access_events", ["case_id", "upload_id", "created_at"])


def downgrade() -> None:
    op.drop_table("evidence_access_events")
    op.drop_column("evidence_uploads", "original_access_enabled")
