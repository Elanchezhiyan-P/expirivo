"""default currency per user

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("currency", sa.String(3), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("users", "currency")
