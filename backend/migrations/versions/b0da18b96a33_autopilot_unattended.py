"""autopilot unattended

Revision ID: b0da18b96a33
Revises: 38fc9aad12bc
Create Date: 2026-12-27 00:00:01

Additive: lets the user choose, before an autopilot run starts, whether
its research stage approves its own data-changing test requests on its
own or waits for a yes in the scan's Research tab, the same choice a
hand-started scan already has.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'b0da18b96a33'
down_revision: Union[str, None] = '38fc9aad12bc'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    columns = {column['name'] for column in sa.inspect(op.get_bind()).get_columns('autopilot_runs')}

    if 'unattended' not in columns:
        op.add_column('autopilot_runs', sa.Column('unattended', sa.Boolean(), server_default=sa.true(), nullable=False))


def downgrade() -> None:
    op.drop_column('autopilot_runs', 'unattended')
