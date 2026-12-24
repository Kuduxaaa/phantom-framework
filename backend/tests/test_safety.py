"""
The emergency stop (`/system/halt`, `docs/design/engagement-safety.md`):
running attacks pause at their place and queued scans are cancelled,
every active entry point refuses while it is on, the state survives a
restart, agents can neither stop nor lift it, and lifting it lets work
start again.
"""

from fastapi.testclient import TestClient

from app.models import Scan
from app.models.scan import ScanStatus, ScanType
from app.runtime.safety import SafetyRuntime
from tests.annotations_support import target
from tests.intruder_support import action, create, template, target_server, wait_for
from tests.repeater_support import target_tab, verb


SYSTEM = '/api/v1/system'


def halted_code(response) -> str:
    """
    The error code of a refused request.
    """

    assert response.status_code == 409, response.text

    return response.json()['error']['code']


def test_the_stop_pauses_attacks_cancels_scans_and_refuses_new_work(client: TestClient, workspace: dict) -> None:
    container = client.app.state.container
    target_id = target(client, '127.0.0.1')['id']

    async def queued_scan() -> int:
        async with container.session_factory() as session:
            scan = Scan(target_id=target_id, scan_type=ScanType.DNS_RESOLUTION, status=ScanStatus.QUEUED)
            session.add(scan)
            await session.commit()

            return scan.id

    with target_server() as server:
        attack = create(
            client, server,
            template     = template('/slow?ms=200&i=§0§'),
            payload_sets = [{'source': {'kind': 'numbers', 'start': 0, 'stop': 39}}],
            options      = {'concurrency': 1, 'rate': 50, 'retries': 0},
        )
        action(client, attack['id'], 'start')
        wait_for(client, attack['id'], lambda item: item['sent'] >= 1)

        scan_id = client.portal.call(queued_scan)
        stopped = client.post(f'{SYSTEM}/halt', json={'reason': 'Client asked to pause testing'})

        assert stopped.status_code == 200, stopped.text
        assert stopped.json()['halted'] is True and stopped.json()['stopped']['attacks'] == 1 and stopped.json()['stopped']['scans'] >= 1

        paused = wait_for(client, attack['id'], lambda item: item['status'] == 'paused')
        tab = target_tab(client, server)

        refused = [
            client.post('/api/v1/scans', json={'target_id': target_id}),
            client.post(f'/api/v1/repeater/tabs/{tab["id"]}/send'),
            client.post('/api/v1/replay', json={'method': 'GET', 'url': f'http://127.0.0.1:{server.port}/', 'headers': []}),
            client.post(f'/api/v1/attacks/{attack["id"]}/resume'),
        ]

        assert [halted_code(response) for response in refused] == ['engagement_halted'] * 4
        assert paused['sent'] < 40

        async def scan_status() -> ScanStatus:
            async with container.session_factory() as session:
                return (await session.get(Scan, scan_id)).status

        assert client.portal.call(scan_status) == ScanStatus.CANCELLED

        state = client.get(f'{SYSTEM}/halt').json()

        assert state['halted'] is True and state['reason'] == 'Client asked to pause testing' and state['since']

        assert client.post(f'{SYSTEM}/resume').json()['halted'] is False

        action(client, attack['id'], 'resume')
        verb(client, tab['id'], 'send')


def test_the_stop_survives_a_restart(client: TestClient) -> None:
    container = client.app.state.container

    client.post(f'{SYSTEM}/halt', json={})

    fresh = SafetyRuntime(container.session_factory, container.bus)
    client.portal.call(fresh.load)

    assert fresh.halted is True

    client.post(f'{SYSTEM}/resume')
    client.portal.call(fresh.load)

    assert fresh.halted is False


def test_agents_can_neither_stop_nor_lift(client: TestClient) -> None:
    for path in ('halt', 'resume'):
        assert client.post(f'{SYSTEM}/{path}', json={}, headers={'Authorization': 'Bearer phm_pat_x'}).status_code == 403
        assert client.post(f'{SYSTEM}/{path}', json={}, headers={'Mcp-Session-Id': 'x'}).status_code == 403

    assert client.get(f'{SYSTEM}/halt').json()['halted'] is False
