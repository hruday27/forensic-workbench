"""Record integrity checks without modifying the original evidence."""

from alembic import op
import sqlalchemy as sa


revision = "0004_evidence_integrity"
down_revision = "0003_evidence_intake"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_verifications",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("upload_id", sa.Uuid(), sa.ForeignKey("evidence_uploads.id", ondelete="CASCADE"), nullable=False),
        sa.Column("checked_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "(status = 'verified' AND reason = 'match') OR "
            "(status = 'failed' AND reason IN ('authentication_failed', 'digest_mismatch')) OR "
            "(status = 'unavailable' AND reason IN ('payload_missing', 'key_unavailable', 'key_unwrap_failed'))",
            name="ck_evidence_verification_outcome",
        ),
    )
    op.create_index("ix_evidence_verifications_upload_checked", "evidence_verifications", ["upload_id", "checked_at"])


def downgrade() -> None:
    op.drop_table("evidence_verifications")
