"""autopilot runs

Revision ID: 38fc9aad12bc
Revises: a4d8e2c6b9f3
Create Date: 2026-12-27 00:00:00

Additive: autopilot runs (docs/guides/autopilot.md) — one whole
assessment of a target, from a goal to a report, driving an ordinary
scan and the report it is read into.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = '38fc9aad12bc'
down_revision: Union[str, None] = 'a4d8e2c6b9f3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if 'autopilot_runs' in set(sa.inspect(op.get_bind()).get_table_names()):
        return

    op.create_table(
        'autopilot_runs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('target_id', sa.Integer(), sa.ForeignKey('targets.id', ondelete='CASCADE'), nullable=False),
        sa.Column('scan_id', sa.Integer(), sa.ForeignKey('scans.id', ondelete='SET NULL'), nullable=True),
        sa.Column('report_id', sa.Integer(), sa.ForeignKey('reports.id', ondelete='SET NULL'), nullable=True),
        sa.Column('goal', sa.Text(), nullable=True),
        sa.Column('status', sa.String(16), server_default='running', nullable=False),
        sa.Column('stage', sa.String(16), server_default='scan', nullable=False),
        sa.Column('actor', sa.String(8), server_default='user', nullable=False),
        sa.Column('agent_id', sa.Integer(), sa.ForeignKey('agents.id', ondelete='SET NULL'), nullable=True),
        sa.Column('goal_applied', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('timeline', sa.JSON(), nullable=False),
        sa.Column('summary', sa.JSON(), nullable=False),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index('ix_autopilot_runs_id', 'autopilot_runs', ['id'])
    op.create_index('ix_autopilot_runs_target_id', 'autopilot_runs', ['target_id'])
    op.create_index('ix_autopilot_runs_scan_id', 'autopilot_runs', ['scan_id'])
    op.create_index('ix_autopilot_runs_status', 'autopilot_runs', ['status'])


def downgrade() -> None:
    op.drop_index('ix_autopilot_runs_status', table_name='autopilot_runs')
    op.drop_index('ix_autopilot_runs_scan_id', table_name='autopilot_runs')
    op.drop_index('ix_autopilot_runs_target_id', table_name='autopilot_runs')
    op.drop_index('ix_autopilot_runs_id', table_name='autopilot_runs')
    op.drop_table('autopilot_runs')
