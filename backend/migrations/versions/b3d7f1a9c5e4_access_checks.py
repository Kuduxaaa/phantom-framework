"""access checks

Revision ID: b3d7f1a9c5e4
Revises: e2a9c4f7b1d6
Create Date: 2026-12-23 21:00:00

Additive: access checks, their rows, and the addresses marked as fine
for everybody (docs/guides/access-check.md).
"""

from typing import List, Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'b3d7f1a9c5e4'
down_revision: Union[str, None] = 'e2a9c4f7b1d6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def stamps() -> List[sa.Column]:
    """
    The creation and change times every table has.
    """

    return [
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    ]


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())

    if 'access_checks' not in existing:
        op.create_table(
            'access_checks',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('vault_id', sa.Integer(), sa.ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False),
            sa.Column('previous_id', sa.Integer(), nullable=True),
            sa.Column('name', sa.String(200), nullable=False),
            sa.Column('status', sa.String(16), server_default='running', nullable=False),
            sa.Column('actor', sa.String(8), server_default='user', nullable=False),
            sa.Column('accounts', sa.JSON(), nullable=False),
            sa.Column('options', sa.JSON(), nullable=False),
            sa.Column('skipped', sa.JSON(), nullable=False),
            sa.Column('counts', sa.JSON(), nullable=False),
            sa.Column('total', sa.Integer(), server_default='0', nullable=False),
            sa.Column('sent', sa.Integer(), server_default='0', nullable=False),
            sa.Column('error', sa.Text(), nullable=True),
            sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
            *stamps(),
        )
        op.create_index('ix_access_checks_id', 'access_checks', ['id'])
        op.create_index('ix_access_check_vault', 'access_checks', ['vault_id', 'id'])

    if 'access_rows' not in existing:
        op.create_table(
            'access_rows',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('check_id', sa.Integer(), sa.ForeignKey('access_checks.id', ondelete='CASCADE'), nullable=False),
            sa.Column('position', sa.Integer(), nullable=False),
            sa.Column('flow_id', sa.Integer(), nullable=False),
            sa.Column('baseline_flow_id', sa.Integer(), nullable=True),
            sa.Column('request_key', sa.String(64), nullable=False),
            sa.Column('method', sa.String(16), nullable=False),
            sa.Column('scheme', sa.String(8), nullable=False),
            sa.Column('host', sa.String(255), nullable=False),
            sa.Column('port', sa.Integer(), nullable=False),
            sa.Column('path', sa.Text(), nullable=False),
            sa.Column('query', sa.Text(), nullable=True),
            sa.Column('pattern', sa.Text(), nullable=False),
            sa.Column('status_code', sa.Integer(), nullable=True),
            sa.Column('size', sa.Integer(), nullable=True),
            sa.Column('owner', sa.String(24), nullable=True),
            sa.Column('facts', sa.JSON(), nullable=False),
            sa.Column('cells', sa.JSON(), nullable=False),
            sa.Column('comparable', sa.Boolean(), server_default=sa.false(), nullable=False),
            sa.Column('state', sa.String(12), server_default='waiting', nullable=False),
            sa.Column('score', sa.Integer(), server_default='0', nullable=False),
            sa.Column('note', sa.String(32), nullable=True),
            sa.Column('change', sa.String(8), nullable=True),
            sa.Column('finding_id', sa.Integer(), nullable=True),
            *stamps(),
        )
        op.create_index('ix_access_rows_id', 'access_rows', ['id'])
        op.create_index('ix_access_row_check', 'access_rows', ['check_id', 'position'])

    if 'access_expectations' not in existing:
        op.create_table(
            'access_expectations',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('vault_id', sa.Integer(), sa.ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False),
            sa.Column('method', sa.String(16), nullable=False),
            sa.Column('host', sa.String(255), nullable=False),
            sa.Column('pattern', sa.String(1024), nullable=False),
            *stamps(),
            sa.UniqueConstraint('vault_id', 'method', 'host', 'pattern', name='uq_access_expectation'),
        )
        op.create_index('ix_access_expectations_id', 'access_expectations', ['id'])


def downgrade() -> None:
    op.drop_table('access_expectations')
    op.drop_table('access_rows')
    op.drop_table('access_checks')
