"""called agents

Revision ID: f7c2e5a9b3d4
Revises: e6b1d4f8a2c3
Create Date: 2026-12-24 20:00:00

Additive: the conversation an agent was called from
(docs/agents/team.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'f7c2e5a9b3d4'
down_revision: Union[str, None] = 'e6b1d4f8a2c3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'parent_id' not in {column['name'] for column in inspector.get_columns('agent_conversations')}:
        op.execute('ALTER TABLE agent_conversations ADD COLUMN parent_id INTEGER REFERENCES agent_conversations(id) ON DELETE CASCADE')


def downgrade() -> None:
    with op.batch_alter_table('agent_conversations') as batch:
        batch.drop_column('parent_id')
