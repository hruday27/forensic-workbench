"""Let administrators restrict the case owner's access to individual uploads."""

from alembic import op
import sqlalchemy as sa


revision = "0012_owner_evidence_access"
down_revision = "0011_evidence_assignments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("evidence_uploads", sa.Column(
        "owner_access_enabled", sa.Boolean(), nullable=False, server_default=sa.true(),
    ))


def downgrade() -> None:
    op.execute("LOCK TABLE evidence_uploads IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM investigation_members AS m
                JOIN investigations AS i ON i.id = m.investigation_id AND m.user_id = i.created_by
                WHERE m.access_version <> 0
            ) THEN
                RAISE EXCEPTION 'Case owner permission history must be preserved';
            END IF;
        END;
        $$;
    """)
    op.drop_column("evidence_uploads", "owner_access_enabled")
