"""
The operations sandbox of a run (`docs/design/engagement-sandbox.md`):
what is made for a run is its own, has no network, and goes with it. Docker
is replaced by a daemon kept in memory.
"""

import asyncio
import time

import pytest

from docker.errors import APIError
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.exceptions import InvalidStateError, ServiceUnavailableError
from app.runtime.operations import OperationsRuntime


class Item:
    def __init__(self, kept: dict, name: str, options: dict):
        self.kept, self.name, self.options = kept, name, options
        self.labels, self.status, self.stuck = options['labels'], 'running', False

    def remove(self, force: bool = False) -> None:
        if self.stuck:
            raise APIError('in use')

        del self.kept[self.name]


class Kept:
    """
    The containers or the volumes of the daemon.
    """

    def __init__(self) -> None:
        self.items, self.broken, self.made = {}, False, lambda: None

    def list(self, filters: dict, all: bool = False) -> list:
        wanted = filters['label'] if isinstance(filters['label'], list) else [filters['label']]

        return [item for item in self.items.values() if set(wanted) <= {f'{key}={value}' for key, value in item.labels.items()}]

    def create(self, name: str, **options) -> None:
        self.items[name] = Item(self.items, name, options)

    def run(self, image: str, name: str, **options) -> None:
        if self.broken:
            raise APIError('no such image')

        self.create(name, **options)
        self.made()


class Daemon:
    def __init__(self) -> None:
        self.containers, self.volumes = Kept(), Kept()

    def _connect(self) -> 'Daemon':
        return self

    def names(self) -> tuple:
        return sorted(self.containers.items), sorted(self.volumes.items)


@pytest.fixture
def daemon() -> Daemon:
    return Daemon()


@pytest.fixture
def on(settings: Settings) -> Settings:
    return settings.model_copy(update={'SANDBOX_OPS_ENABLED': True})


def runtime(settings: Settings, daemon: Daemon, halted=lambda: False) -> OperationsRuntime:
    return OperationsRuntime(settings, daemon, halted)


def test_it_is_off_by_default(settings: Settings, daemon: Daemon) -> None:
    with pytest.raises(ServiceUnavailableError):
        asyncio.run(runtime(settings, daemon).open(1))

    assert daemon.names() == ([], [])


def test_a_run_has_a_sandbox_of_its_own_without_a_network(on: Settings, daemon: Daemon) -> None:
    async def scenario() -> None:
        rooms = runtime(on, daemon)
        first, second = await asyncio.gather(rooms.open(1), rooms.open(2))

        assert first != second and await rooms.open(1) == first
        assert daemon.names() == (sorted([first, second]), sorted([first, second]))

        for name in (first, second):
            options = daemon.containers.items[name].options

            assert options['network_mode'] == 'none' and options['cap_drop'] == ['ALL'] and 'cap_add' not in options
            assert list(options['volumes']) == [name] and options['security_opt'] == ['no-new-privileges']

        await rooms.close(1)
        assert daemon.names() == ([second], [second])

    asyncio.run(scenario())


def test_no_more_are_open_than_allowed(on: Settings, daemon: Daemon) -> None:
    async def scenario() -> None:
        rooms = runtime(on, daemon)
        results = await asyncio.gather(*(rooms.open(run) for run in range(5)), return_exceptions=True)

        assert sum(isinstance(result, InvalidStateError) for result in results) == 5 - on.SANDBOX_OPS_MAX
        assert len(daemon.containers.items) == on.SANDBOX_OPS_MAX

    asyncio.run(scenario())


def test_what_a_crash_left_is_not_reused_and_anothers_is_kept(on: Settings, daemon: Daemon, tmp_path) -> None:
    other = runtime(on.model_copy(update={'FILES_DIR': tmp_path / 'other'}), daemon)

    async def scenario() -> None:
        theirs = await other.open(1)
        name = await runtime(on, daemon).open(1)
        old = daemon.containers.items[name]

        again = runtime(on, daemon)
        assert await again.open(1) == name and daemon.containers.items[name] is not old

        assert await again.close_all() and daemon.names() == ([theirs], [theirs])

    asyncio.run(scenario())


def test_a_stop_while_it_is_made_leaves_nothing(on: Settings, daemon: Daemon) -> None:
    stop = []
    daemon.containers.made = lambda: stop.append(True)

    with pytest.raises(InvalidStateError):
        asyncio.run(runtime(on, daemon, lambda: bool(stop)).open(1))

    assert daemon.names() == ([], [])


def test_a_cancelled_or_failed_start_leaves_nothing(on: Settings, daemon: Daemon) -> None:
    async def cancelled() -> None:
        work = asyncio.ensure_future(runtime(on, daemon).open(1))
        loop = asyncio.get_running_loop()
        daemon.containers.made = lambda: loop.call_soon_threadsafe(work.cancel)

        with pytest.raises(asyncio.CancelledError):
            await work

    # Hold the thread up, so the cancel comes before it is done.
    made = daemon.containers.run

    def run(*args, **options) -> None:
        made(*args, **options)
        time.sleep(0.2)

    daemon.containers.run = run
    asyncio.run(cancelled())
    assert daemon.names() == ([], [])

    daemon.containers.broken = True

    with pytest.raises(ServiceUnavailableError):
        asyncio.run(runtime(on, daemon).open(1))

    assert daemon.names() == ([], [])


def test_what_could_not_be_removed_is_told(on: Settings, daemon: Daemon) -> None:
    async def scenario() -> None:
        rooms = runtime(on, daemon)
        name = await rooms.open(1)
        await rooms.open(2)
        daemon.containers.items[name].stuck = True

        with pytest.raises(ServiceUnavailableError, match=name):
            await rooms.close(1)

        # It does not keep the other one from going.
        assert not await rooms.close_all() and list(daemon.containers.items) == [name]

    asyncio.run(scenario())


def test_the_emergency_stop_removes_them(client: TestClient, on: Settings, daemon: Daemon) -> None:
    container = client.app.state.container
    container.operations = rooms = runtime(on, daemon, lambda: container.safety.halted)
    client.portal.call(rooms.open, 1)

    assert client.post('/api/v1/system/halt', json={'reason': 'test'}).json()['halted'] is True
    assert daemon.names() == ([], [])

    with pytest.raises(InvalidStateError):
        client.portal.call(rooms.open, 1)


def test_two_instances_on_one_machine_keep_separate_keys(on: Settings, tmp_path) -> None:
    from app.runtime.operations import owner_of

    # Same machine, same files directory, different bind port (the 8000/8100
    # case): the keys must differ so one instance's teardown never takes the
    # other's containers, yet stay stable across a restart of the same instance.
    shared = on.model_copy(update={'FILES_DIR': tmp_path / 'shared'})
    first = shared.model_copy(update={'API_PORT': 8000})
    second = shared.model_copy(update={'API_PORT': 8100})

    assert owner_of(first) != owner_of(second)
    assert owner_of(first) == owner_of(first.model_copy())
