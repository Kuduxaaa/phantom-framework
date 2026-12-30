"""
Scheduled scans: a schedule runs when due through the same checks as a
new scan (a target out of scope is refused and recorded, then retried
at the next interval), a run is skipped while the schedule's previous
scan is still live, pausing stops runs, and agents cannot set up
schedules.
"""

import time

from datetime import datetime, timedelta, timezone

import pytest

from fastapi.testclient import TestClient

from app.models import Scan, ScanStatus
from app.models.scan_schedule import ScanSchedule
from app.services.scan_schedules import ScanScheduleService, run_due
from tests.agent_support import issue_token
from tests.annotations_support import target, workspace_url


def due(client: TestClient, minutes: int = 0) -> int:
    container = client.app.state.container

    return client.portal.call(lambda: run_due(container.session_factory, container.bus, container.runner, container.registry, datetime.now(timezone.utc) + timedelta(minutes=minutes)))


def set_status(client: TestClient, scan_id: int, status: ScanStatus) -> None:
    async def change() -> None:
        async with client.app.state.container.session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.status = status
            await session.commit()

    client.portal.call(change)


def finish(client: TestClient, workspace: dict, scan_id: int) -> None:
    deadline = time.time() + 20

    while time.time() < deadline:
        if client.get(f'{workspace_url()}/scans/{scan_id}').json()['status'] in ('completed', 'failed', 'cancelled'):
            return

        time.sleep(0.2)

    raise AssertionError('scan did not finish')


def test_schedules_run_through_the_normal_checks(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/scan-schedules'

    created = client.post(base, json={'target_id': host['id'], 'url': 'http://127.0.0.1:9/', 'config': {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}, 'http': {'timeout': 1}}, 'every_hours': 6, 'first_in_minutes': 0})

    assert created.status_code == 201, created.text
    assert client.post(base, json={'target_id': host['id'], 'url': 'http://elsewhere.test/', 'every_hours': 6}).status_code == 422

    schedule = created.json()

    assert due(client) == 1

    ran = client.get(base).json()[0]

    assert (ran['last_outcome'], ran['last_scan_id'] is not None) == ('started', True)
    assert due(client) == 0

    finish(client, workspace, ran['last_scan_id'])
    set_status(client, ran['last_scan_id'], ScanStatus.RUNNING)

    assert client.post(f'{base}/{schedule["id"]}/run').json()['last_outcome'] == 'skipped'

    set_status(client, ran['last_scan_id'], ScanStatus.COMPLETED)
    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['elsewhere.test'], 'out': []}})

    refused = client.post(f'{base}/{schedule["id"]}/run').json()

    assert refused['last_outcome'] == 'refused' and refused['last_message']

    client.patch(f'{base}/{schedule["id"]}', json={'enabled': False})

    assert due(client, minutes=60 * 24) == 0
    assert client.delete(f'{base}/{schedule["id"]}').status_code == 204


def test_agents_cannot_schedule(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    token, _ = issue_token(client, preset='full_access')

    response = client.post(f'{workspace_url()}/scan-schedules', json={'target_id': host['id'], 'every_hours': 1}, headers={'Authorization': f'Bearer {token}'})

    assert response.status_code in (401, 403)


def test_a_schedule_with_outdated_settings_does_not_stop_the_others(client: TestClient, workspace: dict) -> None:
    """
    Settings an older version saved that no longer validate are named on
    that schedule; the next one runs.
    """

    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/scan-schedules'
    body = {'target_id': host['id'], 'url': 'http://127.0.0.1:9/', 'config': {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}, 'http': {'timeout': 1}}, 'every_hours': 6, 'first_in_minutes': 0}
    outdated, fine = [client.post(base, json=body).json()['id'] for _ in range(2)]

    async def damage() -> None:
        async with client.app.state.container.session_factory() as session:
            (await session.get(ScanSchedule, outdated)).config = {'engines': ['crawler'], 'renamed_option': True}
            await session.commit()

    client.portal.call(damage)

    assert due(client) == 2

    rows = {row['id']: row for row in client.get(base).json()}

    assert rows[outdated]['last_outcome'] == 'refused' and 'renamed_option' in rows[outdated]['last_message']
    assert rows[fine]['last_outcome'] == 'started'
    assert due(client) == 0

    finish(client, workspace, rows[fine]['last_scan_id'])


def test_an_unexpected_error_waits_for_the_next_interval(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/scan-schedules'
    client.post(base, json={'target_id': host['id'], 'every_hours': 6, 'first_in_minutes': 0})

    async def fail(*_args) -> None:
        raise RuntimeError('unexpected')

    monkeypatch.setattr(ScanScheduleService, 'create', fail)

    assert due(client) == 1
    assert client.get(base).json()[0]['last_outcome'] == 'refused'
    assert due(client) == 0
