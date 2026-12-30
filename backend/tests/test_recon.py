"""
Recon runs: public records are asked without touching the host, a run
that sends traffic stays in scope and obeys the emergency stop, internal
names are never told to outside services, and an issue becomes one
finding.
"""

import asyncio
import json
import time

import httpx
import pytest

from fastapi.testclient import TestClient

from app.runtime import recon
from app.runtime.recon import CHUNK, MAX_BYTES, record_text
from app.services.assets.resolve import Discovery
from tests.agent_support import issue_token
from tests.annotations_support import workspace_url
from tests.test_agent_permissions import call, denied


def answers(seen: list) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)

        if request.url.host == 'crt.sh':
            return httpx.Response(200, content=json.dumps([{'name_value': 'api.lab.com\nold.lab.com'}]).encode())

        if request.url.host == 'rdap.org':
            return httpx.Response(200, json={'objectClassName': 'domain', 'ldhName': 'lab.com', 'events': []})

        return httpx.Response(200, json=[['original', 'statuscode', 'timestamp'], ['http://lab.com/backup.zip', '200', '20200101000000']])

    return httpx.MockTransport(answer)


def quiet(client: TestClient) -> list:
    """
    Answer for every outside service, and keep the names of those asked.
    """

    seen: list = []
    runtime = client.app.state.container.recon
    zone = {('lab.com', 'A'): ['192.0.2.1'], ('api.lab.com', 'A'): ['192.0.2.2'], ('lab.com', 'MX'): ['10 mail.lab.com.']}

    async def guess(domains):
        return Discovery()

    runtime.transport = answers(seen)
    runtime.ask = lambda name, kind: seen.append(f'dns {name}') or zone.get((name, kind), [])
    runtime.guess = guess

    return seen


def finished(client: TestClient, base: str, run_id: int) -> dict:
    for _attempt in range(200):
        run = client.get(f'{base}/{run_id}').json()

        if run['status'] != 'running':
            return run

        time.sleep(0.1)

    raise AssertionError('the run did not end')


def states(run: dict) -> dict:
    return {step['name']: step['state'] for step in run['steps']}


def test_public_records_only(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': 'lab.com'})
    base = f'{workspace_url()}/recon'
    seen = quiet(client)

    started = client.post(base, json={'host': 'https://LAB.com/login', 'active': False})

    assert started.status_code == 201, started.text

    run = finished(client, base, started.json()['id'])

    assert run['host'] == 'lab.com' and run['status'] == 'completed'
    assert states(run) == {'dns': 'done', 'registration': 'done', 'subdomains': 'done', 'archive': 'done'}
    assert [(item['name'], bool(item['addresses'])) for item in run['result']['subdomains']['names']] == [('api.lab.com', True), ('old.lab.com', False)]
    assert run['result']['archive']['urls'][0]['notable'] and run['issues'] == 2
    assert {'crt.sh', 'rdap.org', 'web.archive.org'} <= set(seen)

    found = client.get(f'{workspace_url()}/assets', params={'review': ['discovered'], 'search': 'api.lab.com'}).json()['items']

    assert found

    check = next(item['id'] for item in run['checks'] if item['id'] == 'dns.dmarc')
    first = client.post(f'{base}/{run["id"]}/findings', json={'check': check})
    second = client.post(f'{base}/{run["id"]}/findings', json={'check': check})

    assert first.status_code == 201, first.text
    assert first.json()['finding_id'] == second.json()['finding_id']
    assert next(item for item in client.get(f'{base}/{run["id"]}').json()['checks'] if item['id'] == check)['finding_id'] == first.json()['finding_id']
    assert client.post(f'{base}/{run["id"]}/findings', json={'check': 'dns.caa'}).status_code == 409
    assert client.delete(f'{base}/{run["id"]}').status_code == 204
    assert client.get(base).json() == []


def test_a_local_host_is_looked_at_and_never_named_outside(client: TestClient, lab_server: str) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Local', 'target_domain': '127.0.0.1'})
    base = f'{workspace_url()}/recon'
    seen = quiet(client)

    port = httpx.URL(lab_server).port
    run = finished(client, base, client.post(base, json={'host': f'127.0.0.1:{port}'}).json()['id'])

    assert run['status'] == 'completed' and seen == []
    assert run['result']['ports']['checked'] == 1 and [item['port'] for item in run['result']['ports']['open']] == [port]
    assert run['result']['web']['pages'][0]['url'] == f'http://127.0.0.1:{port}/'
    assert states(run)['dns'] == 'skipped' and states(run)['web'] == 'done'


def test_scope_emergency_stop_and_grants(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': 'lab.com', 'scope_enabled': True, 'scope_rules': {'in': ['lab.com', '*.lab.com'], 'out': []}})
    base = f'{workspace_url()}/recon'
    quiet(client)

    assert client.post(base, json={'host': 'other.com'}).json()['error']['code'] == 'out_of_scope'
    assert client.post(base, json={'host': 'not a host'}).status_code == 422

    assert client.post('/api/v1/system/halt', json={}).status_code == 200
    assert client.post(base, json={'host': 'lab.com'}).status_code >= 400
    assert client.post(base, json={'host': 'lab.com', 'active': False}).status_code == 201
    assert client.post('/api/v1/system/resume').status_code == 200

    reader, _token = issue_token(client, preset='read_only')

    assert denied(call(client, reader, 'recon_start', host='lab.com'))['action'] == 'execute'
    assert len(call(client, reader, 'recon_list')['runs']) == 1

    tester, _token = issue_token(client, preset='testing_partner')
    run = call(client, tester, 'recon_start', host='lab.com', active=False)

    assert run['actor'] == 'agent'
    finished(client, base, run['id'])

    learned = call(client, tester, 'recon_get', run_id=run['id'], sections=['subdomains'], limit=1)

    assert list(learned['result']) == ['subdomains'] and len(learned['result']['subdomains']['names']) == 1 and learned['result']['subdomains']['total'] == 2


def test_a_public_record_is_read_no_further_than_its_limit() -> None:
    """
    A service that keeps sending is stopped at the limit, not after the
    whole answer is in memory.
    """

    sent = 0

    async def endless():
        nonlocal sent

        while True:
            sent += CHUNK
            yield b'x' * CHUNK

    async def read() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, content=endless()))) as client:
            async with client.stream('GET', 'https://archive.test/') as response:
                await record_text(response)

    with pytest.raises(ValueError, match='sent more than 20 MiB'):
        asyncio.run(read())

    assert sent <= MAX_BYTES + 2 * CHUNK


def test_a_run_that_cannot_start_ends_as_failed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': 'lab.com'})
    quiet(client)

    def broken(_host: str) -> str:
        raise RuntimeError('no list of public suffixes')

    monkeypatch.setattr(recon, 'registrable_domain', broken)

    base = f'{workspace_url()}/recon'
    run = finished(client, base, client.post(base, json={'host': 'lab.com', 'active': False}).json()['id'])

    assert run['status'] == 'failed' and 'public suffixes' in run['error']
