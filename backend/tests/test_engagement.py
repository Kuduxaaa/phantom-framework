"""
Engagement rules at work (`docs/design/engagement-safety.md`, slice B):
reading and changing the rules (user only, versioned), active testing
off, testing windows, the daily budget counted request by request, the
decision log, and a revoked token's attacks paused.
"""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.core.agents.presets import FULL_ACCESS
from tests.agent_support import issue_token
from tests.annotations_support import target
from tests.intruder_support import action, attacks_url, create, get, template, target_server, values, wait_for
from tests.repeater_support import target_tab
from tests.test_agent_permissions import call


def engagement_url() -> str:
    return '/api/v1/engagement'


def put_rules(client: TestClient, status: int = 200, **rules) -> dict:
    response = client.put(engagement_url(), json=rules)

    assert response.status_code == status, response.text

    return response.json()


def decisions(client: TestClient, **query) -> list:
    return client.get(f'{engagement_url()}/decisions', params=query).json()


def test_rules_are_read_changed_and_versioned_by_the_user_only(client: TestClient, workspace: dict) -> None:
    initial = client.get(engagement_url()).json()

    assert initial['active_testing'] is True and initial['windows'] == [] and initial['refused_now'] is None
    assert initial['today']['used'] == 0 and initial['today']['remaining'] is None

    changed = put_rules(client, timezone='Asia/Tbilisi', daily_budget=10, windows=[{'days': ['mon'], 'start': '09:00', 'end': '18:00'}])

    assert changed['policy_version'] == initial['policy_version'] + 1 and changed['today']['remaining'] == 10
    assert client.put(engagement_url(), json={'active_testing': False}, headers={'Authorization': 'Bearer phm_pat_x'}).status_code == 403
    assert client.put(engagement_url(), json={'timezone': 'Mars/Olympus'}).status_code == 422
    assert client.put(engagement_url(), json={'starts_on': '2026-12-10', 'ends_on': '2026-12-01'}).status_code == 422

    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['127.0.0.1', 'lab.test'], 'out': []}})

    assert client.get(engagement_url()).json()['policy_version'] == changed['policy_version'] + 1


def test_active_testing_off_refuses_and_records(client: TestClient, workspace: dict) -> None:
    with target_server() as server:
        tab = target_tab(client, server)
        put_rules(client, active_testing=False)

        refused = client.post(f'/api/v1/repeater/tabs/{tab["id"]}/send')

        assert refused.status_code == 403 and refused.json()['error']['code'] == 'engagement_refused'
        assert refused.json()['error']['details']['reason'] == 'active_testing_off'

        put_rules(client, active_testing=True)

        assert client.post(f'/api/v1/repeater/tabs/{tab["id"]}/send').status_code == 200

    rows = decisions(client)

    assert [(row['operation'], row['outcome'], row['reason']) for row in rows[:2]] == [('repeater', 'allowed', None), ('repeater', 'refused', 'active_testing_off')]
    assert rows[0]['actor'] == 'user' and rows[0]['host'] == f'127.0.0.1:{server.port}' and rows[0]['policy_version'] > rows[1]['policy_version']
    assert [row['outcome'] for row in decisions(client, outcome='refused')] == ['refused']


def test_scope_refusals_join_the_decision_log(client: TestClient, workspace: dict) -> None:
    """
    A Repeater send, a scan and an attack the scope refuses are listed
    with the address and port they asked for, and count nothing.
    """

    with target_server() as server:
        tab = target_tab(client, server)
        target_id = target(client, '127.0.0.1')['id']
        attack = create(client, server, template=template('/§a§'), payload_sets=[values('x')])
        client.patch('/api/v1/workspace', json={'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1:1'], 'out': []}})

        address = f'127.0.0.1:{server.port}'
        answers = [
            client.post(f'/api/v1/repeater/tabs/{tab["id"]}/send'),
            client.post('/api/v1/scans', json={'target_id': target_id, 'url': f'http://{address}/', 'config': {'engines': ['crawler']}}),
            client.post(f'{attacks_url()}/{attack["id"]}/start'),
        ]

        assert [answer.json()['error']['code'] for answer in answers] == ['out_of_scope'] * 3
        assert not server.received

    rows = decisions(client, outcome='refused')

    assert [(row['operation'], row['host'], row['reason']) for row in rows] == [(name, address, 'out_of_scope') for name in ('attack', 'scan', 'repeater')]


def test_windows_refuse_outside_their_hours(client: TestClient, workspace: dict) -> None:
    today = datetime.now(timezone.utc).weekday()
    other = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'][(today + 3) % 7]
    target_id = target(client, '127.0.0.1')['id']

    put_rules(client, windows=[{'days': [other], 'start': '00:00', 'end': '23:59'}])

    refused = client.post('/api/v1/scans', json={'target_id': target_id})

    assert refused.status_code == 403 and refused.json()['error']['details']['reason'] == 'outside_window'
    assert client.get(engagement_url()).json()['refused_now']['code'] == 'outside_window'


def test_the_daily_budget_counts_every_request(client: TestClient, workspace: dict) -> None:
    with target_server() as server:
        put_rules(client, daily_budget=4)

        replay = {'method': 'GET', 'url': f'http://127.0.0.1:{server.port}/', 'headers': []}

        assert client.post('/api/v1/replay', json=replay).status_code == 200

        attack = create(
            client, server,
            template     = template('/r/§x§'),
            payload_sets = [{'source': {'kind': 'list', 'values': ['a', 'b', 'c', 'd', 'e']}}],
            options      = {'concurrency': 1, 'rate': 50, 'retries': 0},
        )
        action(client, attack['id'], 'start')
        done = wait_for(client, attack['id'], lambda item: item['status'] in ('completed', 'failed'))
        paths = server.paths()

        refused = client.post('/api/v1/replay', json=replay)

    assert len([path for path in paths if path.startswith('/r/')]) == 3
    assert done['errors'] == 2
    assert refused.status_code == 403 and refused.json()['error']['details']['reason'] == 'budget_spent'
    assert client.get(engagement_url()).json()['today'] == {**client.get(engagement_url()).json()['today'], 'used': 4, 'remaining': 0}


def test_revoking_a_token_pauses_its_attacks(client: TestClient, workspace: dict) -> None:
    token, issued = issue_token(client, 'Revoked agent', grants=FULL_ACCESS.to_json())

    with target_server() as server:
        attack = call(
            client, token, 'attack_create',
            scheme       = 'http',
            host         = '127.0.0.1',
            port         = server.port,
            template     = template('/slow?ms=200&i=§0§'),
            payload_sets = [{'source': {'kind': 'numbers', 'start': 0, 'stop': 39}}],
            options      = {'concurrency': 1, 'rate': 10},
        )
        started = call(client, token, 'attack_start', attack_id=attack['id'])

        assert started.get('status') == 'running', started
        wait_for(client, attack['id'], lambda item: item['sent'] >= 1)

        assert client.post(f'/api/v1/connections/tokens/{issued["id"]}/revoke').status_code == 200

        paused = wait_for(client, attack['id'], lambda item: item['status'] == 'paused')

    assert paused['sent'] < 40 and get(client, attack['id'])['actor'] == 'agent'
