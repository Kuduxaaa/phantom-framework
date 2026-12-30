"""Slack and Linear connections and the questions asked there

Revision ID: c4d8e1f7a302
Revises: b7e4d2c9a1f6
Create Date: 2026-12-30 04:00:00
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'c4d8e1f7a302'
down_revision: Union[str, None] = 'b7e4d2c9a1f6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def common() -> list:
    return [
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True)),
    ]


def upgrade() -> None:
    op.create_table(
        'integrations',
        *common(),
        sa.Column('kind', sa.String(16), nullable=False, unique=True),
        sa.Column('account_id', sa.String(64), nullable=False),
        sa.Column('account', sa.String(200), nullable=False),
        sa.Column('acts_as', sa.String(200), nullable=False),
        sa.Column('is_app', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('secrets', sa.Text(), nullable=False),
        sa.Column('token_hint', sa.String(8), nullable=False),
        sa.Column('places', sa.JSON(), nullable=False),
        sa.Column('default_place_id', sa.String(64), nullable=True),
        sa.Column('provider_id', sa.Integer(), sa.ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True),
        sa.Column('paused', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('link_base_url', sa.String(300), nullable=True),
        sa.Column('connected_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_integrations_id', 'integrations', ['id'])

    op.create_table(
        'integration_questions',
        *common(),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('event_id', sa.String(128), nullable=False),
        sa.Column('place_id', sa.String(64), nullable=False),
        sa.Column('place_name', sa.String(200), nullable=False),
        sa.Column('thread', sa.String(64), nullable=True),
        sa.Column('asker', sa.String(200), nullable=False),
        sa.Column('private', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('question', sa.Text(), nullable=False),
        sa.Column('answer', sa.Text(), nullable=True),
        sa.Column('state', sa.String(12), nullable=False),
        sa.Column('reason', sa.String(200), nullable=True),
        sa.Column('finding_ids', sa.JSON(), nullable=False),
        sa.Column('conversation_id', sa.Integer(), sa.ForeignKey('agent_conversations.id', ondelete='SET NULL'), nullable=True),
        sa.Column('asked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('answered_at', sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint('kind', 'event_id', name='uq_integration_question_event'),
    )
    op.create_index('ix_integration_questions_id', 'integration_questions', ['id'])
    op.create_index('ix_integration_questions_conversation_id', 'integration_questions', ['conversation_id'])
    op.create_index('ix_integration_questions_recent', 'integration_questions', ['kind', 'asked_at'])
    op.create_index('ix_integration_questions_thread', 'integration_questions', ['kind', 'place_id', 'thread'])


def downgrade() -> None:
    op.drop_table('integration_questions')
    op.drop_table('integrations')
