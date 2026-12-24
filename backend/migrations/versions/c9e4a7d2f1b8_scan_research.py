"""scan research

Revision ID: c9e4a7d2f1b8
Revises: a8d3f6c1e5b7
Create Date: 2026-12-24 23:30:00

Additive: the hypotheses and steps of a scan's research stage, and which
scan a conversation works for (docs/guides/scan-research.md).
"""

import json

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'c9e4a7d2f1b8'
down_revision: Union[str, None] = 'a8d3f6c1e5b7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def common() -> list:
    return [
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    ]


def forget_stage() -> None:
    """
    Take the stage out of saved scan defaults; older code refuses it.
    """

    connection = op.get_bind()
    settings = sa.table('app_settings', sa.column('key', sa.String()), sa.column('value', sa.JSON()))
    stored = connection.execute(sa.select(settings.c.value).where(settings.c.key == 'scans.defaults')).scalar()
    value = json.loads(stored) if isinstance(stored, str) else stored

    if not isinstance(value, dict) or not isinstance(value.get('engines'), list):
        return

    engines = [name for name in value['engines'] if name != 'research']

    connection.execute(settings.update().where(settings.c.key == 'scans.defaults').values(value={**value, 'engines': engines or ['crawler']}))


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'scan_id' not in {column['name'] for column in inspector.get_columns('agent_conversations')}:
        op.add_column('agent_conversations', sa.Column('scan_id', sa.Integer(), nullable=True))

    if 'scan_hypotheses' in set(inspector.get_table_names()):
        return

    op.create_table(
        'scan_hypotheses',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('scan_id', sa.Integer(), sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('statement', sa.String(300), nullable=False),
        sa.Column('because', sa.Text(), nullable=False),
        sa.Column('confirm_if', sa.Text(), nullable=False),
        sa.Column('refute_if', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(8), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=False),
        sa.Column('url', sa.Text(), nullable=True),
        sa.Column('causes', sa.JSON(), nullable=False),
        sa.Column('basis', sa.JSON(), nullable=False),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('proof', sa.JSON(), nullable=True),
        sa.Column('state', sa.String(12), server_default='open', nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('question', sa.Text(), nullable=True),
        sa.Column('answer', sa.Text(), nullable=True),
        sa.Column('finding_id', sa.Integer(), sa.ForeignKey('findings.id', ondelete='SET NULL'), nullable=True),
        *common(),
    )
    op.create_table(
        'scan_research_steps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('scan_id', sa.Integer(), sa.ForeignKey('scans.id', ondelete='CASCADE'), nullable=False),
        sa.Column('hypothesis_id', sa.Integer(), sa.ForeignKey('scan_hypotheses.id', ondelete='CASCADE'), nullable=True),
        sa.Column('kind', sa.String(12), nullable=False),
        sa.Column('why', sa.Text(), nullable=False),
        sa.Column('outcome', sa.Text(), nullable=True),
        sa.Column('flow_id', sa.Integer(), sa.ForeignKey('proxy_flows.id', ondelete='SET NULL'), nullable=True),
        *common(),
    )

    for table in ('scan_hypotheses', 'scan_research_steps'):
        op.create_index(f'ix_{table}_id', table, ['id'])

    op.create_index('ix_scan_hypothesis_scan', 'scan_hypotheses', ['scan_id', 'id'])
    op.create_index('ix_scan_research_step_scan', 'scan_research_steps', ['scan_id', 'id'])


def downgrade() -> None:
    forget_stage()
    op.drop_table('scan_research_steps')
    op.drop_table('scan_hypotheses')

    with op.batch_alter_table('agent_conversations') as batch:
        batch.drop_column('scan_id')
