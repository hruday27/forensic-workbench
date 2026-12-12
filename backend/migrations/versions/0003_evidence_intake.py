"""Store encrypted uploads, normalized evidence records, and intake activity."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB


revision = "0003_evidence_intake"
down_revision = "0002_investigations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_uploads",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("uploader_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("artifact_type", sa.String(24), nullable=False),
        sa.Column("format", sa.String(8), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("byte_size", sa.Integer(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("warning_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("investigation_id", "artifact_type", "sha256", name="uq_evidence_upload_case_artifact_digest"),
    )
    op.create_index("ix_evidence_upload_case_created", "evidence_uploads", ["investigation_id", "created_at"])
    op.create_table(
        "evidence_payloads",
        sa.Column("upload_id", sa.Uuid(), sa.ForeignKey("evidence_uploads.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
    )
    op.create_table(
        "evidence_records",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("upload_id", sa.Uuid(), sa.ForeignKey("evidence_uploads.id", ondelete="CASCADE"), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("source_reference", sa.String(40), nullable=False),
        sa.Column("attributes", JSONB(), nullable=False),
        sa.Column("warnings", JSONB(), nullable=False),
        sa.UniqueConstraint("upload_id", "position", name="uq_evidence_record_upload_position"),
    )
    op.alter_column("investigation_events", "kind", existing_type=sa.String(16), type_=sa.String(24))
    op.drop_constraint("ck_investigation_events_kind", "investigation_events", type_="check")
    op.create_check_constraint(
        "ck_investigation_events_kind", "investigation_events", "kind IN ('created', 'updated', 'evidence_uploaded')",
    )


def downgrade() -> None:
    events = sa.table("investigation_events", sa.column("kind", sa.String()))
    op.execute(events.delete().where(events.c.kind == "evidence_uploaded"))
    op.drop_constraint("ck_investigation_events_kind", "investigation_events", type_="check")
    op.create_check_constraint("ck_investigation_events_kind", "investigation_events", "kind IN ('created', 'updated')")
    op.alter_column("investigation_events", "kind", existing_type=sa.String(24), type_=sa.String(16))
    op.drop_table("evidence_records")
    op.drop_table("evidence_payloads")
    op.drop_table("evidence_uploads")
