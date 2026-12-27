"""scope switch

Revision ID: a8d3f6c1e5b7
Revises: f7c2e5a9b3d4
Create Date: 2026-12-24 23:00:00

Additive: whether a vault's scope applies (docs/guides/vaults.md). A
vault that already has scope entries or rules keeps its boundary; one
without any starts with the scope off.
"""

import json

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'a8d3f6c1e5b7'
down_revision: Union[str, None] = 'f7c2e5a9b3d4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    connection = op.get_bind()
    inspector = sa.inspect(connection)

    if 'scope_enabled' in {column['name'] for column in inspector.get_columns('vaults')}:
        return

    op.add_column('vaults', sa.Column('scope_enabled', sa.Boolean(), nullable=False, server_default=sa.false()))

    held = {row[0] for row in connection.execute(sa.text('SELECT DISTINCT vault_id FROM scope_entries')).fetchall()}

    for vault_id, stored in connection.execute(sa.text('SELECT id, scope_rules FROM vaults')).fetchall():
        rules = json.loads(stored) if isinstance(stored, str) else stored or {}

        if vault_id in held or any(rules.values()):
            connection.execute(sa.text('UPDATE vaults SET scope_enabled = :on WHERE id = :id'), {'on': True, 'id': vault_id})


def downgrade() -> None:
    with op.batch_alter_table('vaults') as batch:
        batch.drop_column('scope_enabled')
