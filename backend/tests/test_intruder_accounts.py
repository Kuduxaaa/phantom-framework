"""
Intruder attacks signed in with a session account: each request carries
the account's headers and matching cookies over the template's own; an
attack the target keeps refusing pauses and marks the account expired;
the account must belong to the workspace.
"""

from fastapi.testclient import TestClient

from tests.intruder_support import action, create, finished, results, target_server, template, values


TOKEN = 'Bearer intruder-account-4321'


def account(client: TestClient, ) -> dict:
    created = client.post('/api/v1/session-profiles', json={
        'name':    'Attacker',
        'headers': [{'name': 'Authorization', 'value': TOKEN}],
        'cookies': [{'name': 'sid', 'value': 'xyz', 'domain': '127.0.0.1', 'host_only': True}],
    })

    assert created.status_code == 201, created.text

    return created.json()


def header(headers: list, name: str) -> list:
    return [value for key, value in headers if key.lower() == name]


def test_every_request_signs_in_as_the_account(client: TestClient, workspace: dict) -> None:
    profile = account(client)

    with target_server() as target:
        attack = create(
            client, target=target,
            template     = template('/echo/§a§', 'GET', ['Authorization: Bearer template-token']),
            payload_sets = [values('one', 'two')],
            options      = {'rate': 50, 'session_profile_id': profile['id']},
        )
        action(client, attack['id'], 'start')
        done = finished(client, attack['id'])
        received = list(target.received)

    assert done['status'] == 'completed', done
    assert len(received) == 2

    for request in received:
        assert header(request['headers'], 'authorization') == [TOKEN]
        assert header(request['headers'], 'cookie') == ['sid=xyz']


def test_refused_account_pauses_the_attack_and_is_marked_expired(client: TestClient, workspace: dict) -> None:
    profile = account(client)

    with target_server() as target:
        attack = create(
            client, target=target,
            template     = template('/status/§x§'),
            payload_sets = [values(*(['401'] * 6))],
            options      = {'rate': 50, 'concurrency': 1, 'auth_failures': 3, 'session_profile_id': profile['id']},
        )
        action(client, attack['id'], 'start')
        done = finished(client, attack['id'])

    health = client.get(f'/api/v1/session-profiles/{profile["id"]}').json()

    assert done['status'] == 'paused'
    assert health['health'] == 'expired'
    assert len(results(client, attack['id'])) < 6
