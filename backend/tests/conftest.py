"""
Shared test fixtures.

Each test gets an isolated application with its own SQLite database, CA
directory and proxy port, so tests never touch the developer's data.

With `PHANTOM_TEST_POSTGRES` set to a PostgreSQL server URL (a role that
may create databases, e.g. `postgresql+asyncpg://phantom:phantom@127.0.0.1:5432/postgres`),
each test gets a fresh PostgreSQL database there instead, dropped after
the test: the same suite then checks the database the Docker Compose
setup runs on.
"""

import asyncio
import atexit
import os
import shutil
import socket
import uuid
import subprocess
import sys
import tempfile
import time

from pathlib import Path
from typing import Iterator

import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import BACKEND_DIR, Settings
from app.database import Base, build_engine
from app.main import create_app
from app.core.events import InMemoryEventBus
from app.services.payloads import sync_builtin_payloads
from app.services.signature_service import SignatureService
from app.services.skills import sync_builtin_skills
from tests import speedups

import app.models  # noqa: F401


FIXTURES = Path(__file__).parent / 'fixtures'


def own_templates() -> str:
    """
    A copy of the built-in signatures without the thousands of community
    ones, which every application a test starts would load again.
    """

    folder = Path(tempfile.mkdtemp(prefix='phantom-templates-'))
    atexit.register(shutil.rmtree, folder, ignore_errors=True)
    shutil.copytree(BACKEND_DIR / 'templates', folder, dirs_exist_ok=True, ignore=shutil.ignore_patterns('community'))

    return str(folder)


os.environ['TEMPLATES_DIR'] = own_templates()


def free_port() -> int:
    """
    Find a free local TCP port.

    Returns:
        Port number.
    """

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))

        return sock.getsockname()[1]


async def _create_schema(url: str) -> None:
    """
    Create all tables in a fresh database; a SQLite one starts as a copy
    of a template built once per run.

    Args:
        url: Database URL.
    """

    await speedups.fresh_schema(url, _build_schema)


async def _build_schema(url: str) -> None:
    """
    Create all tables, one statement at a time.
    """

    engine = build_engine(url)

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    await engine.dispose()


async def _build_filled(url: str) -> None:
    """
    Create all tables and store what every application start stores, so
    that a start finds it there.
    """

    await _build_schema(url)

    engine = build_engine(url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    bus = InMemoryEventBus()

    async with factory() as session:
        await SignatureService(session, bus).sync_builtin(Settings().TEMPLATES_DIR)

    await sync_builtin_skills(factory, bus)
    await sync_builtin_payloads(factory, bus)
    await engine.dispose()


POSTGRES = os.environ.get('PHANTOM_TEST_POSTGRES')


async def _postgres(statement: str) -> None:
    """
    Run one statement on the PostgreSQL server outside a transaction.
    """

    import asyncpg

    connection = await asyncpg.connect(POSTGRES.replace('postgresql+asyncpg://', 'postgresql://'))

    try:
        await connection.execute(statement)

    finally:
        await connection.close()


@pytest.fixture
def database_url(tmp_path: Path) -> Iterator[str]:
    """
    A fresh database for one test: SQLite in the test's folder, or a new
    PostgreSQL database when `PHANTOM_TEST_POSTGRES` is set.
    """

    if not POSTGRES:
        yield f'sqlite+aiosqlite:///{(tmp_path / "test.db").as_posix()}'

        return

    name = f'phantom_test_{uuid.uuid4().hex[:12]}'
    asyncio.run(_postgres(f'CREATE DATABASE {name}'))

    try:
        yield POSTGRES.rsplit('/', 1)[0] + '/' + name

    finally:
        asyncio.run(_postgres(f'DROP DATABASE IF EXISTS {name} WITH (FORCE)'))


@pytest.fixture
def settings(tmp_path: Path, database_url: str) -> Settings:
    """
    Isolated settings for one test.
    """

    return Settings(
        DATABASE_URL    = database_url,
        PROXY_PORT      = free_port(),
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
        FILES_DIR       = tmp_path / 'files',
        PLUGINS_DIR     = tmp_path / 'plugins',
        INTEL_DIR       = tmp_path / 'intel',
        BROWSER_DIR     = tmp_path / 'browser',
        AGENT_APPROVALS = 'allowed',
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    """
    Running application with an isolated database.
    """

    asyncio.run(speedups.fresh_schema(settings.DATABASE_URL, _build_schema if POSTGRES else _build_filled))

    engine = build_engine(settings.DATABASE_URL)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    with TestClient(create_app(settings, factory)) as test_client:
        yield test_client

    asyncio.run(engine.dispose())


@pytest.fixture
def lab_server() -> Iterator[str]:
    """
    Local intentionally vulnerable HTTP server (reflected XSS on ?q=).

    Yields:
        Base URL of the server.
    """

    port = free_port()
    process = subprocess.Popen([sys.executable, str(FIXTURES / 'lab_server.py'), str(port)])

    for _ in range(50):
        try:
            socket.create_connection(('127.0.0.1', port), timeout=0.1).close()
            break

        except OSError:
            time.sleep(0.1)

    try:
        yield f'http://127.0.0.1:{port}'

    finally:
        process.kill()
        process.wait()


@pytest.fixture
def workspace(client: TestClient) -> dict:
    """
    A workspace scoped to 127.0.0.1.
    """

    response = client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1', 'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1'], 'out': []}})

    return response.json()


def pytest_configure(config) -> None:
    """
    Start the hang watchdog (`tests/watchdog.py`) and reuse what every
    application start repeats (`tests/speedups.py`).
    """

    from tests import watchdog

    speedups.install()
    watchdog.start()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    from tests import watchdog

    watchdog.begin(item.nodeid)

    yield
