"""
SQLite under load: readers do not block writers, and what the database
refuses for a moment is written later, not lost.
"""

import asyncio
import sqlite3

from contextlib import closing
from pathlib import Path

from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.backup.archive import move_aside
from app.core.events import InMemoryEventBus
from app.core.scope import ScopePolicy
from app.database import Base, build_engine
from app.runtime import scan_history
from app.runtime.scan_history import BATCH, ScanHistoryRecorder


EXCHANGE = {'method': 'GET', 'url': 'http://127.0.0.1/', 'response': {'status_code': 200}}


def recorder(factory) -> ScanHistoryRecorder:
    return ScanHistoryRecorder(factory, InMemoryEventBus(), ScopePolicy.from_rules({'in': ['127.0.0.1']}))


def test_a_write_goes_through_while_someone_is_reading(tmp_path: Path) -> None:
    async def run() -> None:
        engine = build_engine(f'sqlite+aiosqlite:///{(tmp_path / "p.db").as_posix()}')
        factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        with closing(sqlite3.connect(tmp_path / 'p.db')) as reader:
            reader.execute('BEGIN')
            reader.execute('SELECT count(*) FROM proxy_flows').fetchone()

            history = recorder(factory)
            await history.record(EXCHANGE)
            await asyncio.wait_for(history.close(), 5)

        await engine.dispose()

        assert (history.recorded, history.lost) == (1, 0)

    asyncio.run(run())


class Refusing:
    """
    A session factory that fails a number of times, then works.
    """

    def __init__(self, failures: int):
        self.failures = failures
        self.stored = 0

    def __call__(self) -> 'Refusing':
        return self

    async def __aenter__(self) -> 'Refusing':
        return self

    async def __aexit__(self, *_error) -> None:
        return None

    def add_all(self, rows: list) -> None:
        self.rows = rows

    async def commit(self) -> None:
        if self.failures:
            self.failures -= 1

            raise OperationalError('INSERT', {}, Exception('database is locked'))

        self.stored += len(self.rows)

        for number, row in enumerate(self.rows, start=1):
            row.id = number


def test_refused_scan_requests_wait_for_the_next_batch(monkeypatch) -> None:
    monkeypatch.setattr(scan_history, 'summary', lambda flow: type('Row', (), {'model_dump': lambda self, mode: {}})())

    async def run() -> None:
        factory = Refusing(failures=1)
        history = recorder(factory)

        for _ in range(BATCH):
            await history.record(EXCHANGE)

        assert (factory.stored, history.lost) == (0, 0)

        for _ in range(BATCH):
            await history.record(EXCHANGE)

        assert (factory.stored, history.recorded, history.lost) == (BATCH * 2, BATCH * 2, 0)

    asyncio.run(run())


def test_requests_refused_to_the_end_are_counted(monkeypatch) -> None:
    monkeypatch.setattr(scan_history, 'RETRY_SECONDS', 0)

    async def run() -> None:
        history = recorder(Refusing(failures=100))
        await history.record(EXCHANGE)
        await history.close()

        assert (history.recorded, history.lost) == (0, 1)

    asyncio.run(run())


def test_a_replaced_database_takes_its_log_along(tmp_path: Path) -> None:
    database = tmp_path / 'p.db'

    for suffix in ('', '-wal', '-shm'):
        database.with_name(database.name + suffix).write_text('old')

    aside = move_aside(database, 'now')

    assert aside is not None
    assert not list(tmp_path.glob('p.db-*')) and not database.exists()
    assert aside.with_name(aside.name + '-wal').read_text() == 'old'
