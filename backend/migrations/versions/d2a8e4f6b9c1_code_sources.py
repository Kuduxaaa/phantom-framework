"""code sources

Revision ID: d2a8e4f6b9c1
Revises: b0da18b96a33
Create Date: 2026-12-27 22:00:00

Additive: Git repositories checked for source code, with an encrypted
credential for a private one.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'd2a8e4f6b9c1'
down_revision: Union[str, None] = 'b0da18b96a33'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'code_sources',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False, unique=True),
        sa.Column('url', sa.String(1000), nullable=False),
        sa.Column('secrets', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table('code_sources')
