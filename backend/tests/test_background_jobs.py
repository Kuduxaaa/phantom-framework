"""
Background work: a loop that dies comes back, a failing turn does not
end an interval, stopping is bounded, and starting or stopping the
application survives one broken component.
"""

import asyncio

import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.background import Supervisor, every
from app.database import build_engine
from app.main import create_app
from tests.conftest import _create_schema


async def until(condition, limit: float = 3.0) -> None:
    """
    Wait for a condition to become true.
    """

    async with asyncio.timeout(limit):
        while not condition():
            await asyncio.sleep(0.005)


async def test_a_job_that_dies_is_started_again() -> None:
    """
    A loop that raises, or returns, runs again and tells how often.
    """

    starts = []

    async def loop() -> None:
        starts.append(1)

        if len(starts) == 1:
            raise RuntimeError('database is locked: secret-path')

        if len(starts) == 2:
            return

        await asyncio.Event().wait()

    supervisor = Supervisor(first_delay=0.01)
    supervisor.start('loop', loop)

    await until(lambda: len(starts) == 3)

    assert supervisor.status() == [{'name': 'loop', 'alive': True, 'restarts': 2, 'error': None}]
    assert await supervisor.stop(1) == []
    assert supervisor.status()[0]['alive'] is False


async def test_a_failing_job_waits_longer_each_time_and_reports_the_kind_of_error() -> None:
    """
    While it waits a job is not alive; only the exception's type is kept.
    """

    moments = []

    async def broken() -> None:
        moments.append(asyncio.get_running_loop().time())

        raise ValueError('token=hunter2')

    supervisor = Supervisor(first_delay=0.05, longest_delay=0.2)
    supervisor.start('broken', broken)

    await until(lambda: len(moments) == 4)
    await until(lambda: not supervisor.status()[0]['alive'])

    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]

    assert gaps[2] > gaps[0] * 2
    assert supervisor.status()[0]['error'] == 'ValueError'
    assert await supervisor.stop(1) == []


async def test_stopping_is_bounded_and_names_what_hangs() -> None:
    """
    A job that ignores its cancellation does not hold the shutdown.
    """

    release = asyncio.Event()

    async def stubborn() -> None:
        try:
            await asyncio.Event().wait()

        finally:
            await release.wait()

    supervisor = Supervisor()
    supervisor.start('stubborn', stubborn)
    supervisor.start('polite', asyncio.Event().wait)
    await asyncio.sleep(0)

    assert await supervisor.stop(0.05) == ['stubborn']

    release.set()

    assert await supervisor.stop(1) == []


async def test_a_name_runs_once() -> None:
    supervisor = Supervisor()
    supervisor.start('one', asyncio.Event().wait)

    with pytest.raises(ValueError):
        supervisor.start('one', asyncio.Event().wait)

    await supervisor.stop(1)


async def test_an_interval_outlives_a_failing_turn() -> None:
    turns = []

    async def work() -> None:
        turns.append(1)

        if len(turns) == 1:
            raise RuntimeError('once')

    task = asyncio.create_task(every(0.001, work, 'It failed'))

    await until(lambda: len(turns) >= 3)
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task


def test_diagnostics_and_metrics_tell_a_dead_job(client: TestClient) -> None:
    """
    Every job is alive on a running workstation; one that fails turns the
    background check to failing.
    """

    supervisor = client.app.state.container.background

    def background() -> dict:
        checks = client.get('/api/v1/system/diagnostics').json()['checks']

        return next(check for check in checks if check['id'] == 'background')

    before = background()

    assert before['state'] == 'ok'
    assert {'scope_dates', 'suspensions', 'revocations', 'scan_schedules', 'asset_recheck'} <= set(before['facts'])

    async def broken() -> None:
        raise RuntimeError('gone')

    async def add() -> None:
        supervisor.start('broken', broken)
        await until(lambda: supervisor.status() and not next(job for job in supervisor.status() if job['name'] == 'broken')['alive'])

    client.portal.call(add)

    after = background()

    assert after['state'] == 'fail' and 'broken' in after['detail']

    jobs = len(supervisor.status())
    metrics = client.get('/api/v1/system/metrics').text

    assert f'phantom_background_jobs{{state="configured"}} {jobs}' in metrics
    assert f'phantom_background_jobs{{state="alive"}} {jobs - 1}' in metrics


def test_a_failed_start_stops_what_had_started(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The scan workers started before the failure do not outlive it.
    """

    asyncio.run(_create_schema(settings.DATABASE_URL))

    engine = build_engine(settings.DATABASE_URL)
    app = create_app(settings, async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False))
    container = app.state.container
    workers = []

    async def refuse() -> None:
        workers.extend(container.runner._workers)

        raise RuntimeError('no providers')

    monkeypatch.setattr(container.providers, 'start', refuse)

    with pytest.raises(RuntimeError, match='no providers'):
        with TestClient(app):
            pass

    assert workers and all(task.done() for task in workers)
    assert container.runner._workers == []

    asyncio.run(engine.dispose())


def test_one_broken_component_does_not_keep_the_rest_running(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A component that raises and one that hangs are passed over; those
    after them still stop.
    """

    asyncio.run(_create_schema(settings.DATABASE_URL))

    engine = build_engine(settings.DATABASE_URL)
    app = create_app(settings, async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False))
    container = app.state.container

    async def fail() -> None:
        raise OSError('broken pipe')

    async def hang() -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(container.drive, 'close', fail)
    monkeypatch.setattr(container.repeater, 'close', hang)
    monkeypatch.setattr('app.main.SHUTDOWN_LIMIT', 0.2)

    with TestClient(app):
        assert container.runner.health()['alive'] > 0

    assert container.runner.health()['alive'] == 0

    asyncio.run(engine.dispose())
