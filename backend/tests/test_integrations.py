"""
Slack and Linear (`docs/design/integrations.md`): connecting, choosing
where they may be asked, who may change that, and Linear issues made from
findings.
"""

import asyncio
import json

import pytest

from fastapi.testclient import TestClient
from sqlalchemy import text

from tests.agent_support import bearer, issue_token
from tests.integration_support import APP, BOT, KEY, ROOT, FakeServices, connect, running_services, state  # noqa: F401
from tests.provider_support import create_provider, wait_for
from tests.reports_support import finding, target


SLACK = {'bot_token': BOT, 'app_token': APP, 'confirm_sharing': True}

LINEAR = {'api_key': KEY, 'confirm_sharing': True}


def test_nothing_is_connected_at_first(client: TestClient, workspace: dict) -> None:
    listed = client.get(ROOT).json()

    assert [(item['kind'], item['state'], item['connected'], item['places']) for item in listed] == [('slack', 'not_connected', False, []), ('linear', 'not_connected', False, [])]


@pytest.mark.parametrize('kind', ['slack', 'linear'])
def test_a_service_that_is_not_connected_says_so(client: TestClient, workspace: dict, kind: str) -> None:
    answers = [client.patch(f'{ROOT}/{kind}', json={'paused': True}), client.post(f'{ROOT}/{kind}/test'), client.get(f'{ROOT}/{kind}/places'), client.delete(f'{ROOT}/{kind}')]

    assert [(answer.status_code, answer.json()['error']['code']) for answer in answers] == [(409, 'integration_not_connected')] * 4
    assert client.get(f'{ROOT}/{kind}/questions').json() == []


def test_agents_do_not_reach_it(client: TestClient, workspace: dict) -> None:
    headers = bearer(issue_token(client, preset='full_access')[0])

    assert client.get(ROOT, headers=headers).status_code == 403
    assert client.post(f'{ROOT}/linear/issues', json={'finding_id': 1, 'team_id': 't', 'title': 'x', 'description': ''}, headers=headers).status_code == 403


def stored(client: TestClient, query: str) -> list:
    async def read() -> list:
        async with client.app.state.container.session_factory() as session:
            return [tuple(row) for row in (await session.execute(text(query))).all()]

    return asyncio.run(read())


@pytest.mark.parametrize(('kind', 'body', 'account', 'acts_as'), [('slack', SLACK, 'Acme', 'phantom'), ('linear', LINEAR, 'Acme', 'Owner')])
def test_connecting_stores_the_tokens_encrypted_and_never_returns_them(client: TestClient, workspace: dict, services: FakeServices, kind: str, body: dict, account: str, acts_as: str) -> None:
    connected = client.put(f'{ROOT}/{kind}', json=body)
    listed = client.get(ROOT)
    secret = stored(client, 'select secrets from integrations')[0][0]

    assert connected.status_code == 200
    assert (connected.json()['state'], connected.json()['account'], connected.json()['acts_as']) == ('needs_places', account, acts_as)
    assert client.post(f'{ROOT}/{kind}/test').json() == {'ok': True, 'message': 'Connected to Acme', 'error_code': None}

    for token in (BOT, APP, KEY):
        assert token not in connected.text + listed.text + secret


def test_a_refused_token_is_not_stored(client: TestClient, workspace: dict, services: FakeServices) -> None:
    refused = client.put(f'{ROOT}/linear', json={**LINEAR, 'api_key': 'lin_api_of_somebody_else'})
    swapped = client.put(f'{ROOT}/slack', json={**SLACK, 'bot_token': APP})
    unconfirmed = client.put(f'{ROOT}/slack', json={**SLACK, 'confirm_sharing': False})

    assert refused.json()['error']['code'] == 'auth'
    assert 'lin_api_of_somebody_else' not in refused.text
    assert (swapped.status_code, unconfirmed.status_code) == (422, 422)
    assert [item['connected'] for item in client.get(ROOT).json()] == [False, False]


def test_nothing_listens_until_channels_and_a_model_are_chosen(client: TestClient, workspace: dict, services: FakeServices) -> None:
    client.put(f'{ROOT}/slack', json=SLACK)
    unknown = client.patch(f'{ROOT}/slack', json={'place_ids': ['C404']})
    chosen = client.patch(f'{ROOT}/slack', json={'place_ids': ['C1']}).json()

    assert unknown.status_code == 422
    assert (chosen['state'], chosen['places'][0]['name']) == ('needs_model', '#security')
    assert services.sockets == 0

    client.patch(f'{ROOT}/slack', json={'provider_id': create_provider(client)['id']})
    wait_for(lambda: state(client, 'slack')['state'] == 'listening')
    paused = client.patch(f'{ROOT}/slack', json={'paused': True}).json()

    assert (paused['state'], paused['places'][0]['id']) == ('paused', 'C1')


def test_a_key_of_another_workspace_forgets_the_teams(client: TestClient, workspace: dict, services: FakeServices) -> None:
    client.put(f'{ROOT}/linear', json=LINEAR)
    client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1']})
    same = client.put(f'{ROOT}/linear', json=LINEAR).json()
    services.organization = 'org-2'
    other = client.put(f'{ROOT}/linear', json=LINEAR).json()

    assert (len(same['places']), other['places']) == (1, [])


@pytest.mark.parametrize('address', ['ftp://phantom.test', 'https://user:pw@phantom.test', 'https://phantom.test/?a=b', 'https://phantom.test/|x>', 'phantom'])
def test_a_link_address_must_be_plain(client: TestClient, workspace: dict, services: FakeServices, address: str) -> None:
    client.put(f'{ROOT}/linear', json=LINEAR)

    assert client.patch(f'{ROOT}/linear', json={'link_base_url': address}).status_code == 422


def test_disconnecting_forgets_the_tokens_and_stops_listening(client: TestClient, workspace: dict, services: FakeServices) -> None:
    connect(client, 'linear')

    assert client.delete(f'{ROOT}/linear').status_code == 204
    assert stored(client, 'select count(*) from integrations') == [(0,)]

    wait_for(lambda: client.app.state.container.integrations.state('linear')[0] == 'connecting')
    asked = len(services.linear)
    client.portal.call(asyncio.sleep, 0.4)

    assert len(services.linear) <= asked + 1


def test_tokens_of_a_lost_key_are_asked_for_again(client: TestClient, workspace: dict, services: FakeServices) -> None:
    client.put(f'{ROOT}/linear', json=LINEAR)

    async def lose() -> None:
        async with client.app.state.container.session_factory() as session:
            await session.execute(text("update integrations set secrets = 'gAAAAABlost'"))
            await session.commit()

    client.portal.call(lose)

    assert client.post(f'{ROOT}/linear/test').json()['error_code'] == 'token_rejected'
    assert client.get(f'{ROOT}/linear/places').json()['error']['code'] == 'auth'


def test_the_setup_names_what_the_listener_needs(client: TestClient, workspace: dict) -> None:
    slack, linear = (client.get(f'{ROOT}/{kind}/setup').json() for kind in ('slack', 'linear'))
    manifest = json.loads(slack['manifest'])

    assert manifest['oauth_config']['scopes']['bot'] == slack['scopes']
    assert manifest['settings'] == {'event_subscriptions': {'bot_events': ['app_mention']}, 'socket_mode_enabled': True}
    assert manifest['features']['slash_commands'][0]['command'] == slack['command'] == '/phantom'
    assert slack['app_token_scope'] == 'connections:write'
    assert (linear['priorities']['critical'], linear['priorities']['info']) == (1, 4)


def test_the_default_team_is_an_allowed_one(client: TestClient, workspace: dict, services: FakeServices) -> None:
    client.put(f'{ROOT}/linear', json=LINEAR)
    refused = client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1'], 'default_place_id': 'team-2'})
    chosen = client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1', 'team-2'], 'default_place_id': 'team-2'}).json()
    kept = client.patch(f'{ROOT}/linear', json={'paused': False}).json()
    removed = client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1']}).json()

    assert refused.status_code == 422
    assert [item['default_place_id'] for item in (chosen, kept, removed)] == ['team-2', 'team-2', None]


@pytest.mark.parametrize(('cause', 'code'), [('token_revoked', 'token_rejected'), ('missing_scope', 'missing_scope'), ('ratelimited', 'rate_limited'), ('fatal_error', 'other')])
def test_a_failed_test_names_the_kind_of_problem(client: TestClient, workspace: dict, services: FakeServices, cause: str, code: str) -> None:
    client.put(f'{ROOT}/slack', json=SLACK)
    services.refuse['auth.test'] = cause
    answer = client.post(f'{ROOT}/slack/test').json()

    assert (answer['ok'], answer['error_code']) == (False, code)


def test_an_issue_is_reviewed_masked_and_kept_as_a_ticket(client: TestClient, workspace: dict, services: FakeServices) -> None:
    found = finding(client, target(client, '127.0.0.1')['id'], title='Missing access check', severity='critical', description='Seen with Authorization: Bearer abcdefghijklmnop1234567890')
    client.put(f'{ROOT}/linear', json=LINEAR)
    client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1'], 'link_base_url': 'https://phantom.test/'})
    asked = {'finding_id': found['id'], 'team_id': 'team-1'}
    draft = client.get(f'{ROOT}/linear/issues/draft', params=asked).json()

    assert (draft['priority'], draft['existing']) == (1, [])
    assert f'https://phantom.test/findings/{found["id"]}' in draft['description']
    assert 'abcdefghijklmnop1234567890' not in draft['description']
    assert not any('issueCreate' in body['query'] for body in services.linear)

    made = client.post(f'{ROOT}/linear/issues', json={**asked, 'title': draft['title'], 'description': 'Edited. Authorization: Bearer abcdefghijklmnop1234567890', 'priority': 2})
    sent = next(body['variables']['input'] for body in services.linear if 'issueCreate' in body['query'])

    assert (made.status_code, made.json()['key'], made.json()['tracker_kind']) == (201, 'SEC-42', 'linear')
    assert (sent['teamId'], sent['priority']) == ('team-1', 2)
    assert 'abcdefghijklmnop1234567890' not in sent['description']
    assert [ticket['key'] for ticket in client.get(f'{ROOT}/linear/issues/draft', params=asked).json()['existing']] == ['SEC-42']


def test_an_issue_goes_only_to_an_allowed_team(client: TestClient, workspace: dict, services: FakeServices) -> None:
    found = finding(client, target(client, '127.0.0.1')['id'])
    client.put(f'{ROOT}/linear', json=LINEAR)
    client.patch(f'{ROOT}/linear', json={'place_ids': ['team-1']})
    answer = client.post(f'{ROOT}/linear/issues', json={'finding_id': found['id'], 'team_id': 'team-2', 'title': 'x', 'description': ''})

    assert answer.status_code == 422
    assert not any('issueCreate' in body['query'] for body in services.linear)
