"""
Scheduled active re-check: a workspace's plan is off until the user turns it
on; a run goes through the same steps as Assets › Discover, so open ports
become services and the scope still decides; a refused step is recorded
with its reason and the next step still runs; only due plans run on the
schedule; agents cannot change or run it; the
emergency stop refuses a run.
"""

import socket
import threading

from datetime import datetime, timedelta, timezone
from typing import Iterator

import pytest

from fastapi.testclient import TestClient

from app.core.assets import ports as core_ports
from app.services.assets import ports as service_ports
from app.services.assets.recheck import recheck_due


@pytest.fixture
def listener() -> Iterator[int]:
    """
    A TCP port that accepts connections.
    """

    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(16)
    running = True

    def serve() -> None:
        while running:
            try:
                connection, _address = server.accept()

            except OSError:
                return

            connection.close()

    threading.Thread(target=serve, daemon=True).start()

    yield server.getsockname()[1]

    running = False
    server.close()


def url(workspace: dict) -> str:
    return '/api/v1/assets/recheck'


def seed_host(client: TestClient, workspace: dict) -> None:
    client.post('/api/v1/assets/import', json={'format': 'csv', 'content': 'type,value\nip,127.0.0.1\n', 'dry_run': False})


def test_plan_is_off_until_turned_on(client: TestClient, workspace: dict) -> None:
    plan = client.get(url(workspace))

    assert plan.status_code == 200, plan.text
    assert plan.json()['every_hours'] == 0
    assert plan.json()['next_run_at'] is None
    assert plan.json()['last_run'] is None

    saved = client.put(url(workspace), json={'every_hours': 24, 'steps': ['ports', 'ports', 'certificates']})

    assert saved.status_code == 200, saved.text
    assert saved.json()['every_hours'] == 24
    assert saved.json()['steps'] == ['ports', 'certificates']
    assert saved.json()['next_run_at'] is not None


def test_plan_is_validated(client: TestClient, workspace: dict) -> None:
    assert client.put(url(workspace), json={'every_hours': 24, 'steps': []}).status_code == 422
    assert client.put(url(workspace), json={'every_hours': 24, 'steps': ['nmap']}).status_code == 422
    assert client.put(url(workspace), json={'every_hours': 10_000, 'steps': ['ports']}).status_code == 422


def test_run_finds_open_ports(client: TestClient, workspace: dict, listener: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_ports, 'PORTS', {listener: 'http'})
    monkeypatch.setattr(core_ports, 'GREETERS', frozenset())
    seed_host(client, workspace)
    client.put(url(workspace), json={'every_hours': 6, 'steps': ['ports']})

    ran = client.post(f'{url(workspace)}/run')

    assert ran.status_code == 200, ran.text

    run = ran.json()['last_run']

    assert run['trigger'] == 'manual'
    assert run['outcomes'][0]['step'] == 'ports'
    assert run['outcomes'][0]['done'] == 1
    assert run['created'] >= 1

    services = client.get('/api/v1/assets', params={'type': 'service', 'limit': 50}).json()['items']

    assert any(str(listener) in item['value'] for item in services)

    next_at = datetime.fromisoformat(ran.json()['next_run_at'])
    started = datetime.fromisoformat(run['started_at'])

    assert next_at - started == timedelta(hours=6)


def test_refused_step_is_recorded_and_the_next_runs(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.assets import recheck

    async def refuse(*_args, **_kwargs):
        from app.core.exceptions import PermissionDeniedError

        raise PermissionDeniedError('Outside the testing window')

    real = recheck.run_step

    async def step(name, facade, workspace_row, container):
        if name == 'ports':
            return await refuse()

        return await real(name, facade, workspace_row, container)

    monkeypatch.setattr(recheck, 'run_step', step)
    client.put(url(workspace), json={'every_hours': 6, 'steps': ['ports', 'certificates']})

    run = client.post(f'{url(workspace)}/run').json()['last_run']

    assert [item['step'] for item in run['outcomes']] == ['ports', 'certificates']
    assert 'testing window' in run['outcomes'][0]['error']
    assert run['outcomes'][1]['error'] is None


def test_only_due_plans_run(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.services.assets import recheck

    calls = []

    async def step(name, facade, workspace_row, container):
        calls.append(name)

        return recheck.RecheckOutcome(step=name)

    monkeypatch.setattr(recheck, 'run_step', step)
    container = client.app.state.container

    client.put(url(workspace), json={'every_hours': 0, 'steps': ['ports']})

    assert client.portal.call(lambda: recheck_due(container)) == 0

    client.put(url(workspace), json={'every_hours': 12, 'steps': ['ports']})

    assert client.portal.call(lambda: recheck_due(container)) == 1
    assert calls == ['ports']
    assert client.get(url(workspace)).json()['last_run']['trigger'] == 'schedule'

    assert client.portal.call(lambda: recheck_due(container)) == 0

    later = lambda: datetime.now(timezone.utc) + timedelta(hours=13)

    assert client.portal.call(lambda: recheck_due(container, later)) == 1


def test_agents_do_not_change_or_run(client: TestClient, workspace: dict) -> None:
    agent = {'Authorization': 'Bearer phm_pat_x'}

    assert client.put(url(workspace), json={'every_hours': 6, 'steps': ['ports']}, headers=agent).status_code == 403
    assert client.post(f'{url(workspace)}/run', headers=agent).status_code == 403


def test_emergency_stop_refuses_a_run(client: TestClient, workspace: dict) -> None:
    client.put(url(workspace), json={'every_hours': 6, 'steps': ['ports']})
    client.post('/api/v1/system/halt', json={'reason': 'test'})

    try:
        refused = client.post(f'{url(workspace)}/run')

        assert refused.status_code in (409, 423), refused.text

    finally:
        client.post('/api/v1/system/resume')
