"""ids of targets and scans are never reused

Revision ID: f1c7d3a9e5b2
Revises: e8b3c5d7f9a1
Create Date: 2026-12-25 01:20:00

SQLite gives the id of the last deleted row to the next one, so a link, a
note or an audit entry about a deleted scan or target could later point
at another. Both tables are rebuilt with AUTOINCREMENT; PostgreSQL
sequences never go back and need nothing.
"""

from typing import Sequence, Union

import sqlalchemy as sa

from alembic import op


revision: str = 'f1c7d3a9e5b2'
down_revision: Union[str, None] = 'e8b3c5d7f9a1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TABLES = ('targets', 'scans')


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
