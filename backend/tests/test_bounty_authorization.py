"""
Withdrawn authorization stops testing: a linked program that closes,
stops being listed, or whose account is refused turns active testing off
in its workspace with the reason (refusals then say why, and the user is
notified), only once; turning it back on is the user's; and the
suspension stops the workspace's queued and running scans.
"""

import pytest

from fastapi.testclient import TestClient

from app.models import Scan, ScanStatus
from app.models.scan import ScanType
from app.runtime.suspensions import stop_workspace_work
from tests.bounty_fixtures import HackerOneFixture, program, scope


BASE = '/api/v1/bounty'


def linked(client: TestClient, handle: str = 'acme') -> tuple:
    server = HackerOneFixture(
        programs=[program('acme', 'Acme', identifier='1'), program('beta', 'Beta', identifier='2')],
        scopes={'acme': [scope('11', 'URL', 'https://api.acme.test')], 'beta': [scope('21', 'URL', 'https://beta.test')]},
    )
    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'}).json()

    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    ids = {item['handle']: item['id'] for item in client.get(f'{BASE}/directory').json()['items']}
    program_id = ids[handle]

    client.post(f'{BASE}/programs/{program_id}/refresh')
    client.put(f'{BASE}/programs/{program_id}/workspace', json={'confirm': True})

    return server, account


def engagement(client: TestClient) -> dict:
    return client.get('/api/v1/engagement').json()


@pytest.mark.parametrize('handle, reason', [('acme', 'closed to submissions'), ('beta', 'no longer listed')])
def test_a_closed_or_unlisted_program_turns_testing_off(client: TestClient, handle: str, reason: str) -> None:
    server, account = linked(client, handle)

    assert engagement(client)['active_testing'] is True

    server.programs[0]['attributes']['submission_state'] = 'disabled'
    server.programs = server.programs[:1]
    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    paused = engagement(client)

    assert paused['active_testing'] is False and reason in paused['paused_reason']
    assert paused['refused_now']['code'] == 'active_testing_off' and reason in paused['refused_now']['message']

    listed = client.get('/api/v1/notifications').json()
    notices = [item for item in (listed['items'] if isinstance(listed, dict) else listed) if item['kind'] == 'testing_suspended']

    assert len(notices) == 1

    version = paused['policy_version']
    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    assert engagement(client)['policy_version'] == version

    restored = client.put('/api/v1/engagement', json={'active_testing': True}).json()

    assert restored['active_testing'] is True and restored['paused_reason'] is None and restored['refused_now'] is None


def test_a_refused_account_suspends_its_workspaces(client: TestClient) -> None:
    server, account = linked(client)

    server.refuse = 401
    assert client.post(f'{BASE}/accounts/{account["id"]}/sync').status_code == 422

    state = engagement(client)

    assert state['active_testing'] is False and 'was refused' in state['paused_reason']


def test_suspension_cancels_the_workspaces_active_scans(client: TestClient) -> None:
    linked(client)
    container = client.app.state.container
    target = client.post('/api/v1/targets', json={'identifier': 'api.acme.test'}).json()

    async def queue() -> int:
        async with container.session_factory() as session:
            row = Scan(target_id=target['id'], scan_type=ScanType.WEB_CRAWL, status=ScanStatus.QUEUED)
            session.add(row)
            await session.commit()

            return row.id

    scan_id = client.portal.call(queue)
    cancelled = []

    class Runner:
        async def cancel(self, ident: int) -> bool:
            cancelled.append(ident)

            return True

    class Stand:
        session_factory = container.session_factory
        bus = container.bus
        intruder = container.intruder
        runner = Runner()

    stopped = client.portal.call(stop_workspace_work, Stand())

    assert cancelled == [scan_id] and stopped == {'scans': 1, 'attacks': 0}

