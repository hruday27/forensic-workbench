"""Identify the wrapping key used for each stored original."""

from alembic import op
import sqlalchemy as sa


revision = "0007_wrapping_key_version"
down_revision = "0006_search_disclosure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("evidence_payloads", sa.Column(
        "wrapping_key_id", sa.String(36), nullable=False, server_default="legacy",
    ))
    op.create_check_constraint(
        "ck_evidence_payload_wrapping_key_id", "evidence_payloads",
        "wrapping_key_id = 'legacy' OR wrapping_key_id ~ '^key-[0-9a-f]{32}$'",
    )


def downgrade() -> None:
    op.execute("LOCK TABLE evidence_payloads IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM evidence_payloads WHERE wrapping_key_id <> 'legacy') THEN
                RAISE EXCEPTION 'The wrapping key column is required by versioned evidence';
            END IF;
        END $$;
    """)
    op.drop_constraint("ck_evidence_payload_wrapping_key_id", "evidence_payloads", type_="check")
    op.drop_column("evidence_payloads", "wrapping_key_id")
