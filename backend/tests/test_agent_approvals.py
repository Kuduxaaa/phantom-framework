"""
Agent approvals: with approvals on, an agent's scan waits for the user
(`approval_required`, one request per agent, operation and host, with a
notification); only the user decides and changes the mode; an approval
is spent by one start; a denial or a spent approval asks again; the
user's own scans never ask; `allowed` lets agents start within the
other rules. While the scope is off, an agent's request to a host that is
not a target waits the same way, and approving it adds the target.
"""

import asyncio

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.core.agents.presets import FULL_ACCESS
from app.models.testing_approval import TestingApproval
from app.services.agent_approvals import spend
from tests.agent_support import bearer, issue_token
from tests.annotations_support import target
from tests.test_agent_permissions import call


BASE = '/api/v1/agent-approvals'


def test_an_agent_scan_waits_for_the_user(client: TestClient, workspace: dict) -> None:
    token, _issued = issue_token(client, 'Scanner', grants=FULL_ACCESS.to_json())
    target_id = target(client, '127.0.0.1')['id']

    assert client.get(f'{BASE}/mode').json() == {'mode': 'allowed'}
    assert client.put(f'{BASE}/mode', json={'mode': 'ask'}, headers=bearer(token)).status_code == 403
    assert client.put(f'{BASE}/mode', json={'mode': 'ask'}).json() == {'mode': 'ask'}

    first = call(client, token, 'scan_start', target_id=target_id)

    assert first['error']['code'] == 'approval_required', first
    approval_id = first['error']['details']['approval_id']

    again = call(client, token, 'scan_start', target_id=target_id)

    assert again['error']['details']['approval_id'] == approval_id

    pending = client.get(BASE, params={'status': 'pending'}).json()

    assert [(item['id'], item['operation'], item['host']) for item in pending] == [(approval_id, 'scan', '127.0.0.1')]
    assert any(item['kind'] == 'agent_approval' for item in client.get('/api/v1/notifications').json())

    assert client.post(f'{BASE}/{approval_id}/decision', json={'approve': True}, headers=bearer(token)).status_code == 403
    assert client.post(f'{BASE}/{approval_id}/decision', json={'approve': True}).json()['status'] == 'approved'
    assert client.post(f'{BASE}/{approval_id}/decision', json={'approve': False}).status_code == 409

    started = call(client, token, 'scan_start', target_id=target_id)

    assert started.get('status') == 'queued', started
    assert client.get(BASE).json()[0]['status'] == 'used'

    asked = call(client, token, 'scan_start', target_id=target_id)

    assert asked['error']['code'] == 'approval_required' and asked['error']['details']['approval_id'] != approval_id
    assert client.post(f'{BASE}/{asked["error"]["details"]["approval_id"]}/decision', json={'approve': False}).json()['status'] == 'denied'
    assert call(client, token, 'scan_start', target_id=target_id)['error']['code'] == 'approval_required'

    assert client.post('/api/v1/scans', json={'target_id': target_id}).status_code == 202

    client.put(f'{BASE}/mode', json={'mode': 'allowed'})

    assert call(client, token, 'scan_start', target_id=target_id).get('status') == 'queued'


def test_with_the_scope_off_an_agent_reaches_only_targets(client: TestClient, workspace: dict) -> None:
    token, _issued = issue_token(client, 'Prober', grants=FULL_ACCESS.to_json())
    target(client, '127.0.0.1')

    assert client.patch('/api/v1/workspace', json={'scope_enabled': False}).json()['scope_enabled'] is False

    client.put(f'{BASE}/mode', json={'mode': 'ask'})

    known = call(client, token, 'flow_replay', method='GET', url='http://127.0.0.1:9/')

    assert isinstance(known.get('error'), str), known

    for name, arguments in (('flow_replay', {'method': 'GET', 'url': 'http://localhost:9/'}), ('target_create', {'identifier': 'localhost'})):
        refused = call(client, token, name, **arguments)

        assert refused['error']['code'] == 'approval_required', refused
        assert refused['error']['details']['operation'] == 'host' and refused['error']['details']['host'] == 'localhost'

    pending = client.get(BASE, params={'status': 'pending'}).json()

    assert [(item['operation'], item['host']) for item in pending] == [('host', 'localhost')]
    assert client.post(f'{BASE}/{pending[0]["id"]}/decision', json={'approve': True}).json()['status'] == 'approved'
    assert 'localhost' in [item['identifier'] for item in client.get('/api/v1/targets').json()]

    allowed = call(client, token, 'flow_replay', method='GET', url='http://localhost:9/')

    assert isinstance(allowed.get('error'), str), allowed
    assert client.get(BASE, params={'status': 'pending'}).json() == []


def test_one_approval_lets_one_of_two_calls_through(client: TestClient, workspace: dict) -> None:
    """
    Calls that arrive together cannot share a single approval.
    """

    token, _issued = issue_token(client, 'Racer', grants=FULL_ACCESS.to_json())
    target_id = target(client, '127.0.0.1')['id']
    client.put(f'{BASE}/mode', json={'mode': 'ask'})

    asked = call(client, token, 'scan_start', target_id=target_id)['error']['details']['approval_id']
    client.post(f'{BASE}/{asked}/decision', json={'approve': True})
    container = client.app.state.container

    async def together() -> list:
        moment = datetime.now(timezone.utc)

        async def one() -> bool:
            async with container.session_factory() as session:
                return await spend(session, (TestingApproval.operation == 'scan',), moment)

        return await asyncio.gather(*(one() for _ in range(5)))

    assert sorted(client.portal.call(together)) == [False, False, False, False, True]
