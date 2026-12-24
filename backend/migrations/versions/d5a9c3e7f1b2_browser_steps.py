"""browser steps

Revision ID: d5a9c3e7f1b2
Revises: c4f8a2d6e1b9
Create Date: 2026-12-24 12:00:00

Additive: what was done in the research browser, and what exactly an
approval request is about (docs/guides/research-browser.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'd5a9c3e7f1b2'
down_revision: Union[str, None] = 'c4f8a2d6e1b9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'detail' not in {column['name'] for column in inspector.get_columns('testing_approvals')}:
        op.add_column('testing_approvals', sa.Column('detail', sa.String(300), nullable=True))

    if 'browser_steps' in set(inspector.get_table_names()):
        return

    op.create_table(
        'browser_steps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('vault_id', sa.Integer(), sa.ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False),
        sa.Column('session', sa.String(64), nullable=False),
        sa.Column('actor', sa.String(8), server_default='user', nullable=False),
        sa.Column('agent_label', sa.String(120), nullable=True),
        sa.Column('action', sa.String(16), nullable=False),
        sa.Column('target', sa.String(500), nullable=True),
        sa.Column('url', sa.String(2048), nullable=True),
        sa.Column('title', sa.String(300), nullable=True),
        sa.Column('status', sa.String(8), server_default='done', nullable=False),
        sa.Column('note', sa.Text(), nullable=True),
        sa.Column('requests', sa.JSON(), nullable=False),
        sa.Column('console', sa.JSON(), nullable=False),
        sa.Column('dialogs', sa.JSON(), nullable=False),
        sa.Column('proof', sa.String(500), nullable=True),
        sa.Column('picture', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('duration_ms', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_browser_steps_id', 'browser_steps', ['id'])
    op.create_index('ix_browser_step_vault', 'browser_steps', ['vault_id', 'id'])


def downgrade() -> None:
    op.drop_table('browser_steps')

    with op.batch_alter_table('testing_approvals') as batch:
        batch.drop_column('detail')
