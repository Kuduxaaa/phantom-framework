"""code source ssh

Revision ID: f3c7a1d8e4b2
Revises: d2a8e4f6b9c1
Create Date: 2026-12-28 02:50:00

Additive: the known_hosts line pinned for a code source reached over
SSH, checked again on every later clone of that source.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'f3c7a1d8e4b2'
down_revision: Union[str, None] = 'd2a8e4f6b9c1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('code_sources', sa.Column('host_key', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('code_sources', 'host_key')
