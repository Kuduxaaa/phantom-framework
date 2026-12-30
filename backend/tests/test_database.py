"""
The database layer: errors never quote stored values, and rows deleted
in bulk have indexed references, and the migrations form one chain.
"""

import asyncio

import pytest

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import UniqueConstraint, text
from sqlalchemy.exc import OperationalError

from app.config import BACKEND_DIR
from app.database import Base, build_engine


DELETED_IN_BULK = frozenset({'findings', 'proxy_flows', 'scan_hypotheses'})


def test_errors_do_not_quote_the_values_of_a_statement() -> None:
    """
    Database errors are logged; the values are captured traffic.
    """

    async def fail() -> None:
        engine = build_engine('sqlite+aiosqlite://')

        try:
            async with engine.connect() as connection:
                await connection.execute(text('INSERT INTO missing (cookie) VALUES (:cookie)'), {'cookie': 'session=s3cret'})

        finally:
            await engine.dispose()

    with pytest.raises(OperationalError) as raised:
        asyncio.run(fail())

    assert 's3cret' not in str(raised.value)


def test_references_to_rows_deleted_in_bulk_are_indexed() -> None:
    """
    Each deletion looks up the rows that refer to the deleted one; without
    an index it reads the whole referring table.
    """

    missing = []

    for table in Base.metadata.sorted_tables:
        keys    = [table.primary_key, *(item for item in table.constraints if isinstance(item, UniqueConstraint))]
        leading = {list(item.columns)[0].name for item in [*table.indexes, *keys]}

        missing += [
            f'{table.name}.{column.name}'
            for column in table.columns
            for key in column.foreign_keys
            if key.column.table.name in DELETED_IN_BULK and column.name not in leading
        ]

    assert missing == []


def test_the_migrations_have_one_head() -> None:
    """
    Two migrations written side by side from the same parent stop the
    application from starting.
    """

    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / 'alembic.ini')))

    assert len(script.get_heads()) == 1, script.get_heads()
