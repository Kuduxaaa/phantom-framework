"""plan objective severity

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-12-30 13:00:00

Additive: a plan objective records the severity of its finding, so an
attack path can compose a severity from its links
(docs/roadmap/m11-autonomous-operations.md).
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'b2c3d4e5f6a7'
down_revision: Union[str, None] = 'a1b2c3d4e5f6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'plan_objectives' not in set(inspector.get_table_names()):
        return

    columns = {column['name'] for column in inspector.get_columns('plan_objectives')}

    if 'severity' not in columns:
        op.add_column('plan_objectives', sa.Column('severity', sa.String(length=12), nullable=True))


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    if 'plan_objectives' not in set(inspector.get_table_names()):
        return

    columns = {column['name'] for column in inspector.get_columns('plan_objectives')}

    if 'severity' in columns:
        op.drop_column('plan_objectives', 'severity')
