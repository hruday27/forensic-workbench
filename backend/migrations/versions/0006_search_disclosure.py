"""Track disclosure for new investigation searches."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0006_search_disclosure"
down_revision = "0005_investigation_search"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigation_queries", sa.Column("disclosure", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("investigation_queries", "disclosure")
