"""general workspace

Revision ID: d2b6f8a4c7e1
Revises: c9e4a7d2f1b8
Create Date: 2026-12-24 23:30:00

Data only: the workspace made by itself on a first run was named after
`localhost`, which nobody chose. It has no domain now.
"""

from typing import Sequence, Union

from alembic import op


revision: str = 'd2b6f8a4c7e1'
down_revision: Union[str, None] = 'c9e4a7d2f1b8'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE vaults SET target_domain = '' WHERE name = 'Research' AND target_domain = 'localhost'")


def downgrade() -> None:
    op.execute("UPDATE vaults SET target_domain = 'localhost' WHERE name = 'Research' AND target_domain = ''")
