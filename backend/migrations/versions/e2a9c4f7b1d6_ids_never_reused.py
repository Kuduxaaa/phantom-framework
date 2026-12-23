"""ids of findings, notes and history requests are never reused

Revision ID: e2a9c4f7b1d6
Revises: a7c3e9f1b5d2
Create Date: 2026-12-24 00:20:00

SQLite gives the id of the last deleted row to the next one. A report
section names its finding, note and evidence by id, so after a deletion
it could show another finding. The three tables are rebuilt with
AUTOINCREMENT; PostgreSQL sequences never go back and need nothing.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'e2a9c4f7b1d6'
down_revision: Union[str, None] = 'a7c3e9f1b5d2'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ('findings', 'research_notes', 'proxy_flows')


def _autoincrements(table: str) -> bool:
    """
    Whether a table already counts its ids.
    """

    sql = op.get_bind().execute(sa.text("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = :name"), {'name': table}).scalar()

    return 'AUTOINCREMENT' in (sql or '').upper()


def _rebuild(autoincrement: bool) -> None:
    """
    Rebuild the tables that count their ids differently.
    """

    if op.get_bind().dialect.name != 'sqlite':
        return

    for table in TABLES:
        if _autoincrements(table) != autoincrement:
            with op.batch_alter_table(table, recreate='always', table_kwargs={'sqlite_autoincrement': autoincrement}):
                pass


def upgrade() -> None:
    _rebuild(True)


def downgrade() -> None:
    _rebuild(False)
