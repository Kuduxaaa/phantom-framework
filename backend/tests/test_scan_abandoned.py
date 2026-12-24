"""
A scan never stays running without a worker: cancelling one that lost its
worker ends it, and the last write is tried again on a busy database.
"""

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.engines import engine_registry
from app.models import Scan
from app.models.scan import ScanStatus, ScanType
from app.runtime import scan_runner
from app.runtime.scan_runner import RunState, ScanRunner
from tests.annotations_support import target


API = '/api/v1'


def running_scan(client: TestClient, workspace: dict) -> int:
    """
    A scan row marked running that no worker holds.
    """

    container = client.app.state.container
    target_id = target(client, '127.0.0.1')['id']

    async def store() -> int:
        async with container.session_factory() as session:
            row = Scan(target_id=target_id, scan_type=ScanType.DNS_RESOLUTION, status=ScanStatus.RUNNING)
            session.add(row)
            await session.commit()

            return row.id

    return client.portal.call(store)


def test_cancel_ends_a_scan_without_a_worker(client: TestClient, workspace: dict) -> None:
    """
    Cancel answers normally and the scan can then be deleted.
    """

    scan_id = running_scan(client, workspace)
    cancelled = client.post(f'{API}/scans/{scan_id}/cancel')

    assert cancelled.status_code < 300, cancelled.text
    assert client.get(f'{API}/scans/{scan_id}').json()['status'] == 'cancelled'
    assert client.delete(f'{API}/scans/{scan_id}').status_code < 300


def test_the_last_write_is_retried(client: TestClient, workspace: dict, monkeypatch) -> None:
    """
    A locked database delays the terminal state, it does not lose it.
    """

    container = client.app.state.container
    scan_id = running_scan(client, workspace)
    runner = ScanRunner(session_factory=container.session_factory, bus=container.bus, registry=engine_registry, concurrency=1)
    write = runner._write_abandoned
    tries = []

    async def busy(*args) -> None:
        tries.append(args)

        if len(tries) < 3:
            raise OperationalError('UPDATE', {}, Exception('database is locked'))

        await write(*args)

    monkeypatch.setattr(scan_runner, 'ABANDON_PAUSE', 0)
    monkeypatch.setattr(runner, '_write_abandoned', busy)

    client.portal.call(runner._abandon, scan_id, RunState(scan_id=scan_id, cancel_requested=True))

    assert len(tries) == 3 and client.get(f'{API}/scans/{scan_id}').json()['status'] == 'cancelled'
