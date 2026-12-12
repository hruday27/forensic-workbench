"""Store protected, case-scoped report snapshots."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0010_investigation_reports"
down_revision = "0009_audit_chain"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "investigation_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("investigation_id", sa.Uuid(), sa.ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("actor_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("snapshot", postgresql.JSONB(), nullable=False),
    )
    op.create_index("ix_reports_case_actor_created", "investigation_reports", ["investigation_id", "actor_id", "created_at"])


def downgrade() -> None:
    op.execute("LOCK TABLE investigation_reports IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM investigation_reports) THEN
                RAISE EXCEPTION 'Existing investigation reports must be preserved';
            END IF;
        END;
        $$
    """)
    op.drop_table("investigation_reports")
