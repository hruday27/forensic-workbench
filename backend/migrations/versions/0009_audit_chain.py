"""Add append-only, authenticated audit chains."""

from alembic import op
import sqlalchemy as sa


revision = "0009_audit_chain"
down_revision = "0008_original_disclosure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "audit_heads",
        sa.Column("scope", sa.String(36), primary_key=True),
        sa.Column("last_sequence", sa.BigInteger(), nullable=False),
        sa.Column("last_hash", sa.String(64), nullable=False),
        sa.Column("seal", sa.String(64), nullable=False),
    )
    op.create_table(
        "audit_events",
        sa.Column("scope", sa.String(36), primary_key=True),
        sa.Column("sequence", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("actor_id", sa.Uuid()),
        sa.Column("case_id", sa.Uuid()),
        sa.Column("evidence_id", sa.Uuid()),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("previous_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
    )
    op.execute("""
        CREATE FUNCTION reject_audit_event_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Audit events are append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_event_change()
    """)


def downgrade() -> None:
    op.execute("LOCK TABLE audit_events IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM audit_events) THEN
                RAISE EXCEPTION 'Existing audit events must be preserved';
            END IF;
        END;
        $$
    """)
    op.drop_table("audit_events")
    op.drop_table("audit_heads")
    op.execute("DROP FUNCTION reject_audit_event_change()")
