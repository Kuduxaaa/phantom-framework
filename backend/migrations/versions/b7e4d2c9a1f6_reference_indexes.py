"""index the references to rows deleted in bulk

Revision ID: b7e4d2c9a1f6
Revises: b2c3d4e5f6a7
Create Date: 2026-12-30 02:30:00

Deleting a finding, a flow or a hypothesis looks up every row that refers
to it; without an index each deletion read the whole referring table.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'b7e4d2c9a1f6'
down_revision: Union[str, None] = 'b2c3d4e5f6a7'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

REFERENCES = (
    ('findings', 'duplicate_of_id'),
    ('scan_hypotheses', 'finding_id'),
    ('scan_research_steps', 'hypothesis_id'),
    ('scan_research_steps', 'flow_id'),
)


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())

    for table, column in REFERENCES:
        name = f'ix_{table}_{column}'

        if name not in {index['name'] for index in inspector.get_indexes(table)}:
            op.create_index(name, table, [column])


def downgrade() -> None:
    for table, column in REFERENCES:
        op.drop_index(f'ix_{table}_{column}', table_name=table)
