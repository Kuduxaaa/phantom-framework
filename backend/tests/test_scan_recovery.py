"""
Restart recovery of scans: a scan stored as running when the workstation
starts failed with the process, so it is marked failed with the reason;
a queued scan goes back on the queue; finished scans are left alone.
"""

from fastapi.testclient import TestClient

from app.engines import engine_registry
from app.models import Scan
from app.models.scan import ScanStatus, ScanType
from app.runtime.scan_runner import ScanRunner
from tests.annotations_support import target


def test_running_scans_fail_and_queued_ones_requeue(client: TestClient, workspace: dict) -> None:
    """
    A fresh runner recovers what a previous process left behind.
    """

    container = client.app.state.container
    target_id = target(client, '127.0.0.1')['id']

    async def store() -> dict:
        async with container.session_factory() as session:
            rows = {
                status: Scan(target_id=target_id, scan_type=ScanType.DNS_RESOLUTION, status=status)
                for status in (ScanStatus.RUNNING, ScanStatus.QUEUED, ScanStatus.COMPLETED)
            }

            session.add_all(rows.values())
            await session.commit()

            return {status: row.id for status, row in rows.items()}

    ids = client.portal.call(store)
    runner = ScanRunner(session_factory=container.session_factory, bus=container.bus, registry=engine_registry, concurrency=1)

    client.portal.call(runner._recover)

    async def read() -> dict:
        async with container.session_factory() as session:
            return {status: await session.get(Scan, scan_id) for status, scan_id in ids.items()}

    rows = client.portal.call(read)
    queued = []

    while not runner._queue.empty():
        queued.append(runner._queue.get_nowait())

    assert rows[ScanStatus.RUNNING].status == ScanStatus.FAILED
    assert 'restarted' in (rows[ScanStatus.RUNNING].error_message or '')
    assert rows[ScanStatus.COMPLETED].status == ScanStatus.COMPLETED
    assert ids[ScanStatus.QUEUED] in queued and ids[ScanStatus.RUNNING] not in queued
