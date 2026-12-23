"""built-in payload collections

Revision ID: b3e7f1c9d2a4
Revises: b3d7f1a9c5e4
Create Date: 2026-12-23 20:00:00

Additive: a global collection may be a built-in starter list, shipped
with Phantom and synced from its file at startup (docs/guides/payloads.md).
`builtin_key` marks it and is unique; `builtin_checksum` is the content
hash the seeder stores so an unchanged file re-syncs nothing.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'b3e7f1c9d2a4'
down_revision: Union[str, None] = 'b3d7f1a9c5e4'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    existing = {column['name'] for column in sa.inspect(op.get_bind()).get_columns('payload_collections')}

    with op.batch_alter_table('payload_collections') as batch:
        if 'builtin_key' not in existing:
            batch.add_column(sa.Column('builtin_key', sa.String(length=64), nullable=True))

        if 'builtin_checksum' not in existing:
            batch.add_column(sa.Column('builtin_checksum', sa.String(length=64), nullable=True))

    op.create_index('uq_payload_collection_builtin_key', 'payload_collections', ['builtin_key'], unique=True)


def downgrade() -> None:
    op.drop_index('uq_payload_collection_builtin_key', table_name='payload_collections')

    with op.batch_alter_table('payload_collections') as batch:
        batch.drop_column('builtin_checksum')
        batch.drop_column('builtin_key')
