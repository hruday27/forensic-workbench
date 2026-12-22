"""Allow administrators to share selected evidence uploads."""

from alembic import op
import sqlalchemy as sa


revision = "0011_evidence_assignments"
down_revision = "0010_investigation_reports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("investigation_members", "investigation_queries", "investigation_reports"):
        op.add_column(table, sa.Column("access_version", sa.Integer(), nullable=False, server_default="0"))
    op.create_table(
        "evidence_assignments",
        sa.Column("upload_id", sa.Uuid(), sa.ForeignKey("evidence_uploads.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_index("ix_evidence_assignments_user_id", "evidence_assignments", ["user_id"])


def downgrade() -> None:
    op.execute("LOCK TABLE investigation_members IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM investigation_members WHERE access_version <> 0) THEN
                RAISE EXCEPTION 'Evidence access restrictions must be preserved';
            END IF;
        END;
        $$;
    """)
    op.drop_table("evidence_assignments")
    for table in ("investigation_reports", "investigation_queries", "investigation_members"):
        op.drop_column(table, "access_version")
