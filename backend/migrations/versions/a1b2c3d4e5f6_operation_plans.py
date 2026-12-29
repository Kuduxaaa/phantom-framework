"""operation plans

Revision ID: a1b2c3d4e5f6
Revises: f3c7a1d8e4b2
Create Date: 2026-12-30 12:00:00

Additive: the operation plan and its objectives and facts — the
orchestrator's executable work graph for an engagement
(docs/roadmap/m11-autonomous-operations.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'a1b2c3d4e5f6'
down_revision: Union[str, None] = 'f3c7a1d8e4b2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())

    if 'operation_plans' not in tables:
        op.create_table(
            'operation_plans',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('conversation_id', sa.Integer(), sa.ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=True),
            sa.Column('target_id', sa.Integer(), sa.ForeignKey('targets.id', ondelete='CASCADE'), nullable=True),
            sa.Column('goal', sa.Text(), nullable=True),
            sa.Column('status', sa.String(length=16), nullable=False, server_default='active'),
            sa.Column('revision', sa.Integer(), nullable=False, server_default='1'),
            sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index('ix_operation_plans_conversation_id', 'operation_plans', ['conversation_id'])
        op.create_index('ix_operation_plans_target_id', 'operation_plans', ['target_id'])
        op.create_index('ix_operation_plans_status', 'operation_plans', ['status'])

    if 'plan_objectives' not in tables:
        op.create_table(
            'plan_objectives',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('plan_id', sa.Integer(), sa.ForeignKey('operation_plans.id', ondelete='CASCADE'), nullable=False),
            sa.Column('obj_key', sa.String(length=80), nullable=False),
            sa.Column('position', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('title', sa.Text(), nullable=False),
            sa.Column('phase', sa.String(length=40), nullable=True),
            sa.Column('priority', sa.Integer(), nullable=False, server_default='0'),
            sa.Column('blocked_by', sa.JSON(), nullable=False),
            sa.Column('any_of', sa.JSON(), nullable=False),
            sa.Column('required_fact_ids', sa.JSON(), nullable=False),
            sa.Column('produces_fact_ids', sa.JSON(), nullable=False),
            sa.Column('parent_key', sa.String(length=80), nullable=True),
            sa.Column('status', sa.String(length=16), nullable=False, server_default='pending'),
            sa.Column('outcome', sa.String(length=16), nullable=True),
            sa.Column('evidence_path', sa.Text(), nullable=True),
            sa.Column('blocked_reason', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint('plan_id', 'obj_key', name='uq_plan_objective_key'),
        )
        op.create_index('ix_plan_objectives_plan_id', 'plan_objectives', ['plan_id'])
        op.create_index('ix_plan_objectives_obj_key', 'plan_objectives', ['obj_key'])
        op.create_index('ix_plan_objectives_status', 'plan_objectives', ['status'])

    if 'plan_facts' not in tables:
        op.create_table(
            'plan_facts',
            sa.Column('id', sa.Integer(), primary_key=True),
            sa.Column('plan_id', sa.Integer(), sa.ForeignKey('operation_plans.id', ondelete='CASCADE'), nullable=False),
            sa.Column('fact_key', sa.String(length=80), nullable=False),
            sa.Column('producer_key', sa.String(length=80), nullable=False),
            sa.Column('evidence_path', sa.Text(), nullable=False),
            sa.Column('revoked', sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column('revoked_reason', sa.Text(), nullable=True),
            sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
            sa.UniqueConstraint('plan_id', 'fact_key', name='uq_plan_fact_key'),
        )
        op.create_index('ix_plan_facts_plan_id', 'plan_facts', ['plan_id'])
        op.create_index('ix_plan_facts_fact_key', 'plan_facts', ['fact_key'])


def downgrade() -> None:
    op.drop_table('plan_facts')
    op.drop_table('plan_objectives')
    op.drop_table('operation_plans')
