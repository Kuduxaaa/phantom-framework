"""
Recon runs: public records are asked without touching the host, a run
that sends traffic stays in scope and obeys the emergency stop, internal
names are never told to outside services, and an issue becomes one
finding.
"""

import json
import time

import httpx

from fastapi.testclient import TestClient

from app.services.assets.resolve import Discovery
from tests.agent_support import issue_token
from tests.annotations_support import vault_url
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
    vault = client.post('/api/v1/vaults', json={'name': 'Lab', 'target_domain': 'lab.com'}).json()
    base = f'{vault_url(vault["id"])}/recon'
    seen = quiet(client)

    started = client.post(base, json={'host': 'https://LAB.com/login', 'active': False})

    assert started.status_code == 201, started.text

    run = finished(client, base, started.json()['id'])

    assert run['host'] == 'lab.com' and run['status'] == 'completed'
    assert states(run) == {'dns': 'done', 'registration': 'done', 'subdomains': 'done', 'archive': 'done'}
    assert [(item['name'], bool(item['addresses'])) for item in run['result']['subdomains']['names']] == [('api.lab.com', True), ('old.lab.com', False)]
    assert run['result']['archive']['urls'][0]['notable'] and run['issues'] == 2
    assert {'crt.sh', 'rdap.org', 'web.archive.org'} <= set(seen)

    found = client.get(f'{vault_url(vault["id"])}/assets', params={'review': ['discovered'], 'search': 'api.lab.com'}).json()['items']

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
    vault = client.post('/api/v1/vaults', json={'name': 'Local', 'target_domain': '127.0.0.1'}).json()
    base = f'{vault_url(vault["id"])}/recon'
    seen = quiet(client)

    port = httpx.URL(lab_server).port
    run = finished(client, base, client.post(base, json={'host': f'127.0.0.1:{port}'}).json()['id'])

    assert run['status'] == 'completed' and seen == []
    assert port in [item['port'] for item in run['result']['ports']['open']]
    assert run['result']['web']['pages'][0]['url'] == f'http://127.0.0.1:{port}/'
    assert states(run)['dns'] == 'skipped' and states(run)['web'] == 'done'


def test_scope_emergency_stop_and_grants(client: TestClient) -> None:
    vault = client.post('/api/v1/vaults', json={'name': 'Lab', 'target_domain': 'lab.com', 'scope_enabled': True}).json()
    base = f'{vault_url(vault["id"])}/recon'
    quiet(client)

    assert client.post(base, json={'host': 'other.com'}).json()['error']['code'] == 'out_of_scope'
    assert client.post(base, json={'host': 'not a host'}).status_code == 422

    assert client.post('/api/v1/system/halt', json={}).status_code == 200
    assert client.post(base, json={'host': 'lab.com'}).status_code >= 400
    assert client.post(base, json={'host': 'lab.com', 'active': False}).status_code == 201
    assert client.post('/api/v1/system/resume').status_code == 200

    reader, _token = issue_token(client, preset='read_only')

    assert denied(call(client, reader, 'recon_start', vault_id=vault['id'], host='lab.com'))['action'] == 'execute'
    assert len(call(client, reader, 'recon_list', vault_id=vault['id'])['runs']) == 1

    tester, _token = issue_token(client, preset='testing_partner')
    run = call(client, tester, 'recon_start', vault_id=vault['id'], host='lab.com', active=False)

    assert run['actor'] == 'agent'
    finished(client, base, run['id'])

    learned = call(client, tester, 'recon_get', vault_id=vault['id'], run_id=run['id'], sections=['subdomains'], limit=1)

    assert list(learned['result']) == ['subdomains'] and len(learned['result']['subdomains']['names']) == 1 and learned['result']['subdomains']['total'] == 2
