"""remove team runs

Revision ID: a4d8e2c6b9f3
Revises: f1c7d3a9e5b2
Create Date: 2026-12-26 00:30:00

Agents are called from a conversation, so the separate runs with their
steps, claims and messages go. The conversations of past runs are kept as
archived ones. The two starters that only worked in a run go when they are
as Phantom made them; an agent the user changed or made with one of their
duties stays, as a researcher that only reads.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'a4d8e2c6b9f3'
down_revision: Union[str, None] = 'f1c7d3a9e5b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ('team_messages', 'team_claims', 'team_steps', 'team_runs')

UNTOUCHED = (
    ('coordinator', 'Coordinator', 'Start with what is already known about the target: its requests, roles and earlier findings. Prefer a few sharp tasks over many vague ones.'),
    ('reporter', 'Reporter', 'Write for a developer who has to fix it today. Plain words, no filler.'),
)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    present = set(inspector.get_table_names())

    if 'team_run_id' in {column['name'] for column in inspector.get_columns('agent_conversations')}:
        op.execute('UPDATE agent_conversations SET archived_at = CURRENT_TIMESTAMP WHERE team_run_id IS NOT NULL AND archived_at IS NULL')
        op.execute('ALTER TABLE agent_conversations DROP COLUMN team_run_id')

    for table in TABLES:
        if table in present:
            op.drop_table(table)

    for key, name, prompt in UNTOUCHED:
        bind.execute(
            sa.text("DELETE FROM team_agents WHERE key = :key AND name = :name AND duty = :key AND prompt = :prompt AND about = ''"),
            {'key': key, 'name': name, 'prompt': prompt},
        )

    op.execute("UPDATE team_agents SET access = 'read', duty = 'researcher' WHERE duty IN ('coordinator', 'reporter')")
    op.execute("UPDATE team_agents SET key = NULL WHERE key IN ('coordinator', 'reporter')")


def common() -> list:
    return [
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
    ]


def downgrade() -> None:
    """
    The tables come back empty.
    """

    op.add_column('agent_conversations', sa.Column('team_run_id', sa.Integer(), nullable=True))
    op.create_table(
        'team_runs',
        sa.Column('id', sa.Integer(), primary_key=True),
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

    for table in TABLES:
        op.create_index(f'ix_{table}_id', table, ['id'])

    op.create_index('ix_team_step_run', 'team_steps', ['run_id', 'id'])
    op.create_index('ix_team_step_conversation', 'team_steps', ['conversation_id'])
    op.create_index('ix_team_claim_run', 'team_claims', ['run_id', 'id'])
    op.create_index('ix_team_message_run', 'team_messages', ['run_id', 'id'])
