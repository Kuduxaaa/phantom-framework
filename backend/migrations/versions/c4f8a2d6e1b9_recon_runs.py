"""recon runs

Revision ID: c4f8a2d6e1b9
Revises: b3e7f1c9d2a4
Create Date: 2026-12-24 10:00:00

Additive: recon runs (docs/guides/recon.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'c4f8a2d6e1b9'
down_revision: Union[str, None] = 'b3e7f1c9d2a4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if 'recon_runs' in set(sa.inspect(op.get_bind()).get_table_names()):
        return

    op.create_table(
        'recon_runs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('vault_id', sa.Integer(), sa.ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False),
        sa.Column('host', sa.String(255), nullable=False),
        sa.Column('port', sa.Integer(), nullable=True),
        sa.Column('active', sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column('status', sa.String(16), server_default='running', nullable=False),
        sa.Column('actor', sa.String(8), server_default='user', nullable=False),
        sa.Column('steps', sa.JSON(), nullable=False),
        sa.Column('result', sa.JSON(), nullable=False),
        sa.Column('checks', sa.JSON(), nullable=False),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_recon_runs_id', 'recon_runs', ['id'])
    op.create_index('ix_recon_run_vault', 'recon_runs', ['vault_id', 'id'])


def downgrade() -> None:
    op.drop_table('recon_runs')
