"""
Database engine and session management.

Exposes a single async engine, a session factory, and the declarative `Base`
that every model inherits from. SQLite connections get foreign keys enabled so
cascade rules behave the same as on PostgreSQL, and a write-ahead log so
reading never blocks a write: scans, the proxy and agents write while the
interface reads.
"""

from sqlite3 import DatabaseError
from typing import AsyncIterator

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

from app.config import settings


BUSY_SECONDS = 30

Base = declarative_base()


def build_engine(url: str, echo: bool = False) -> AsyncEngine:
    """
    Create an async SQLAlchemy engine for the given URL. Its errors never
    quote the values of a statement: they reach the log, and the values
    are captured traffic, credentials and notes.

    Args:
        url: SQLAlchemy async database URL.
        echo: Log every SQL statement.

    Returns:
        Configured AsyncEngine.
    """

    sqlite  = url.startswith('sqlite')
    options = {'connect_args': {'timeout': BUSY_SECONDS}} if sqlite else {}
    engine  = create_async_engine(url, echo=echo, future=True, hide_parameters=True, **options)

    if sqlite:
        event.listen(engine.sync_engine, 'connect', _prepare_sqlite)

    return engine


def _prepare_sqlite(dbapi_connection, _record) -> None:
    """
    Turn on foreign keys and the write-ahead log for a new SQLite
    connection. A file system that cannot hold the log keeps SQLite's own
    journal.

    Args:
        dbapi_connection: Raw DB-API connection.
        _record: Connection pool record (unused).
    """

    cursor = dbapi_connection.cursor()
    cursor.execute('PRAGMA foreign_keys=ON')

    try:
        cursor.execute('PRAGMA journal_mode=WAL')
        journal = cursor.fetchone()

        if journal and journal[0] == 'wal':
            cursor.execute('PRAGMA synchronous=NORMAL')

    except DatabaseError:
        pass

    cursor.close()


engine = build_engine(settings.DATABASE_URL, echo=settings.DEBUG)

SessionFactory = async_sessionmaker(
    engine,
    class_           = AsyncSession,
    expire_on_commit = False,
)


async def get_session() -> AsyncIterator[AsyncSession]:
    """
    Yield a database session scoped to one request.

    Yields:
        AsyncSession bound to the application engine.
    """

    async with SessionFactory() as session:
        yield session
