"""
Private execution environments: a scan started in an environment waits
for its worker instead of running here; the worker (Phantom's own
engines) claims it with its token, scans the local lab within the
environment's networks, reports findings and log lines, leases requests
through the engagement gate and completes it; a user cancel reaches the
worker; tokens and networks are checked.
"""

import asyncio
import time

from typing import List

import httpx
import pytest

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.environments import allows, parse_networks
from app.runtime.remote_scans import STALE_SECONDS
from scripts.scan_worker import work
from tests.agent_support import bearer, issue_token


API = '/api/v1/execution-environments'


def relay(client: TestClient, calls: List[str]) -> httpx.MockTransport:
    """
    Sends the worker's requests to the test app.
    """

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        answer = client.post(request.url.path, content=request.content, headers={'Authorization': request.headers['authorization'], 'Content-Type': 'application/json'})

        return httpx.Response(answer.status_code, content=answer.content, headers={'Content-Type': 'application/json'})

    return httpx.MockTransport(handle)


def environment(client: TestClient, workspace: dict, networks=('127.0.0.0/8',)) -> dict:
    created = client.post(API, json={'name': 'Lab segment', 'networks': list(networks)})

    assert created.status_code == 201, created.text

    return created.json()


def start(client: TestClient, workspace: dict, url: str, environment_id: int) -> dict:
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    created = client.post('/api/v1/scans', json={'target_id': target['id'], 'url': url, 'config': {'signatures': {'tags': ['xss']}}, 'environment_id': environment_id})

    assert created.status_code == 202, created.text

    return created.json()


def scan_of(client: TestClient, workspace: dict, scan_id: int) -> dict:
    return client.get(f'/api/v1/scans/{scan_id}').json()


def test_a_worker_runs_the_scan_and_reports_back(client: TestClient, workspace: dict, lab_server: str) -> None:
    made = environment(client, workspace)
    token = made['token']

    assert token.startswith('phx_') and made['environment']['token_prefix'] == token[:10]

    scan = start(client, workspace, f'{lab_server}/', made['environment']['id'])
    time.sleep(0.5)

    assert scan_of(client, workspace, scan['id'])['status'] == 'queued'
    assert client.get(API).json()[0]['queued'] == 1

    calls: List[str] = []
    ran = asyncio.run(work('http://testserver', token, once=True, transport=relay(client, calls)))
    detail = scan_of(client, workspace, scan['id'])
    findings = client.get('/api/v1/findings').json()

    assert ran == 1 and detail['status'] == 'completed', detail
    assert any('/search' in (item['affected_url'] or '') for item in findings)
    assert any(line['text'] == 'Claimed by Lab segment' for line in detail['log'])
    assert any(path.endswith('/lease') for path in calls) and calls[-1].endswith('/complete')
    assert client.get(API).json()[0]['last_seen_at'] is not None


def test_requests_outside_the_networks_are_never_sent(client: TestClient, workspace: dict, lab_server: str) -> None:
    made = environment(client, workspace, networks=('10.99.0.0/16',))
    scan = start(client, workspace, f'{lab_server}/', made['environment']['id'])

    asyncio.run(work('http://testserver', made['token'], once=True, transport=relay(client, [])))
    detail = scan_of(client, workspace, scan['id'])

    assert detail['status'] == 'completed' and detail['result_summary']['outside_networks'] == ['127.0.0.1']
    assert client.get('/api/v1/findings').json() == []


def test_a_cancel_reaches_the_worker(client: TestClient, workspace: dict, lab_server: str) -> None:
    made = environment(client, workspace)
    scan = start(client, workspace, f'{lab_server}/', made['environment']['id'])
    transport = relay(client, [])
    cancelled = {'sent': False}

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith('/lease') and not cancelled['sent']:
            cancelled['sent'] = True
            client.post(f'/api/v1/scans/{scan["id"]}/cancel')

        return transport.handler(request)

    asyncio.run(work('http://testserver', made['token'], once=True, transport=httpx.MockTransport(handle)))

    assert scan_of(client, workspace, scan['id'])['status'] == 'cancelled'


def test_a_silent_worker_does_not_keep_its_scan_running(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A worker that claimed a scan and vanished has it ended by the
    background check; a failure to store that is tried again.
    """

    made = environment(client, workspace)
    scan = start(client, workspace, 'http://127.0.0.1:9/', made['environment']['id'])
    claimed = client.post('/api/v1/workers/claim', headers=bearer(made['token'])).json()
    remote = client.app.state.container.remote_scans

    assert claimed['scan_id'] == scan['id']

    client.portal.call(remote.sweep)

    assert scan_of(client, workspace, scan['id'])['status'] == 'running'

    remote._runs[scan['id']].seen -= STALE_SECONDS + 1
    sessions = remote._session_factory

    def unavailable():
        raise OperationalError('SELECT', {}, Exception('database is locked'))

    monkeypatch.setattr(remote, '_session_factory', unavailable)
    client.portal.call(remote.sweep)
    monkeypatch.setattr(remote, '_session_factory', sessions)

    assert scan_of(client, workspace, scan['id'])['status'] == 'running'

    client.portal.call(remote.sweep)

    assert scan_of(client, workspace, scan['id'])['status'] == 'failed'
    assert 'remote-scans' in {job['name'] for job in client.app.state.container.background.status()}


def test_tokens_and_agents_are_checked(client: TestClient, workspace: dict) -> None:
    made = environment(client, workspace)
    agent, _ = issue_token(client, preset='full_access')

    assert client.post('/api/v1/workers/claim', headers={'Authorization': 'Bearer phx_wrong'}).status_code == 403
    assert client.post('/api/v1/workers/claim', headers=bearer(made['token'])).json() is None
    assert client.get(API, headers=bearer(agent)).status_code == 403
    assert client.post(API, json={'name': 'x', 'networks': ['not a network']}).status_code == 422

    rotated = client.post(f'{API}/{made["environment"]["id"]}/rotate').json()

    assert client.post('/api/v1/workers/claim', headers=bearer(made['token'])).status_code == 403
    assert client.post('/api/v1/workers/claim', headers=bearer(rotated['token'])).status_code == 200

    client.patch(f'{API}/{made["environment"]["id"]}', json={'enabled': False})

    assert client.post('/api/v1/workers/claim', headers=bearer(rotated['token'])).status_code == 403
    assert client.delete(f'{API}/{made["environment"]["id"]}').status_code == 204


def test_networks_are_canonical_and_checked() -> None:
    assert parse_networks(['10.0.0.5', '10.0.0.0/8 ', '10.0.0.0/8']) == ['10.0.0.0/8', '10.0.0.5/32']
    assert allows(['10.0.0.0/8'], '10.2.3.4') and not allows(['10.0.0.0/8'], '192.168.0.1') and not allows(['10.0.0.0/8'], 'nope')

    with pytest.raises(ValueError):
        parse_networks([])
