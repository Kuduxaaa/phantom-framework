"""conversation approval bypass

Revision ID: a7c3e9f1b5d2
Revises: d4f6a8c0e2b5
Create Date: 2026-12-23 18:00:00

Additive: whether a provider conversation runs its calls without asking
(docs/guides/agent-approvals.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'a7c3e9f1b5d2'
down_revision: Union[str, None] = 'd4f6a8c0e2b5'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    existing = {column['name'] for column in sa.inspect(op.get_bind()).get_columns('agent_conversations')}

    if 'bypass_approvals' not in existing:
        with op.batch_alter_table('agent_conversations') as batch:
            batch.add_column(sa.Column('bypass_approvals', sa.Boolean(), server_default=sa.false(), nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('agent_conversations') as batch:
        batch.drop_column('bypass_approvals')
