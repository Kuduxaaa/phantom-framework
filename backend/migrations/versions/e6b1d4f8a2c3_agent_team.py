"""agent team

Revision ID: e6b1d4f8a2c3
Revises: d5a9c3e7f1b2
Create Date: 2026-12-24 18:00:00

Additive: agents that work together, their runs, steps, claims and
messages (docs/agents/team.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'e6b1d4f8a2c3'
down_revision: Union[str, None] = 'd5a9c3e7f1b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def common() -> list:
    return [
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    ]


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'team_run_id' not in {column['name'] for column in inspector.get_columns('agent_conversations')}:
        op.add_column('agent_conversations', sa.Column('team_run_id', sa.Integer(), nullable=True))

    if 'team_agents' in set(inspector.get_table_names()):
        return

    op.create_table(
        'team_agents',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('key', sa.String(32), nullable=True, unique=True),
        sa.Column('name', sa.String(60), nullable=False),
        sa.Column('duty', sa.String(16), nullable=False),
        sa.Column('about', sa.String(200), server_default='', nullable=False),
        sa.Column('prompt', sa.Text(), server_default='', nullable=False),
        sa.Column('icon', sa.String(32), server_default='agent', nullable=False),
        sa.Column('skills', sa.JSON(), nullable=False),
        sa.Column('access', sa.String(8), server_default='read', nullable=False),
        sa.Column('provider_id', sa.Integer(), sa.ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True),
        sa.Column('model', sa.String(128), nullable=True),
        sa.Column('enabled', sa.Boolean(), server_default=sa.true(), nullable=False),
        *common(),
    )
    op.create_table(
        'team_runs',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('vault_id', sa.Integer(), sa.ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False),
        sa.Column('goal', sa.Text(), nullable=False),
        sa.Column('status', sa.String(12), server_default='running', nullable=False),
        sa.Column('phase', sa.String(12), server_default='plan', nullable=False),
        sa.Column('agents', sa.JSON(), nullable=False),
        sa.Column('provider_id', sa.Integer(), sa.ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True),
        sa.Column('model', sa.String(128), nullable=True),
        sa.Column('token_limit', sa.Integer(), nullable=False),
        sa.Column('unattended', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('report', sa.Text(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        *common(),
    )
    op.create_table(
        'team_steps',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('run_id', sa.Integer(), sa.ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False),
        sa.Column('agent_id', sa.Integer(), sa.ForeignKey('team_agents.id', ondelete='SET NULL'), nullable=True),
        sa.Column('agent_name', sa.String(60), nullable=False),
        sa.Column('duty', sa.String(16), nullable=False),
        sa.Column('icon', sa.String(32), nullable=False),
        sa.Column('kind', sa.String(12), nullable=False),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('brief', sa.Text(), nullable=False),
        sa.Column('status', sa.String(12), server_default='waiting', nullable=False),
        sa.Column('conversation_id', sa.Integer(), sa.ForeignKey('agent_conversations.id', ondelete='SET NULL'), nullable=True),
        sa.Column('result', sa.Text(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        *common(),
    )
    op.create_table(
        'team_claims',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('run_id', sa.Integer(), sa.ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False),
        sa.Column('step_id', sa.Integer(), sa.ForeignKey('team_steps.id', ondelete='CASCADE'), nullable=False),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(8), nullable=False),
        sa.Column('steps', sa.Text(), nullable=False),
        sa.Column('url', sa.Text(), nullable=True),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('state', sa.String(12), server_default='open', nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('verdict_evidence', sa.JSON(), nullable=False),
        sa.Column('verified_by', sa.Integer(), sa.ForeignKey('team_steps.id', ondelete='SET NULL'), nullable=True),
        sa.Column('finding_id', sa.Integer(), sa.ForeignKey('findings.id', ondelete='SET NULL'), nullable=True),
        *common(),
    )
    op.create_table(
        'team_messages',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('run_id', sa.Integer(), sa.ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False),
        sa.Column('step_id', sa.Integer(), sa.ForeignKey('team_steps.id', ondelete='SET NULL'), nullable=True),
        sa.Column('sender', sa.String(60), nullable=False),
        sa.Column('recipient', sa.String(60), nullable=False),
        sa.Column('text', sa.Text(), nullable=False),
        *common(),
    )

    for table in ('team_agents', 'team_runs', 'team_steps', 'team_claims', 'team_messages'):
        op.create_index(f'ix_{table}_id', table, ['id'])

    op.create_index('ix_team_run_vault', 'team_runs', ['vault_id', 'id'])
    op.create_index('ix_team_step_run', 'team_steps', ['run_id', 'id'])
    op.create_index('ix_team_step_conversation', 'team_steps', ['conversation_id'])
    op.create_index('ix_team_claim_run', 'team_claims', ['run_id', 'id'])
    op.create_index('ix_team_message_run', 'team_messages', ['run_id', 'id'])


def downgrade() -> None:
    for table in ('team_messages', 'team_claims', 'team_steps', 'team_runs', 'team_agents'):
        op.drop_table(table)

    with op.batch_alter_table('agent_conversations') as batch:
        batch.drop_column('team_run_id')
