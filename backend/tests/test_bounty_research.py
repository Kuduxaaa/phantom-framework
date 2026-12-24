"""
What the researcher keeps around programs: the directory filters on the
asset types of the latest scope and on recent scope changes; a policy
that changes is kept as a new version; private notes; saved directory
views that round-trip their filters; and agents refused.
"""

from fastapi.testclient import TestClient

from tests.agent_support import bearer, default_token
from tests.bounty_fixtures import HackerOneFixture, program, scope


BASE = '/api/v1/bounty'


def handles(client: TestClient, **params: object) -> list:
    return [item['handle'] for item in client.get(f'{BASE}/directory', params=params).json()['items']]


def setup(client: TestClient) -> tuple:
    server = HackerOneFixture(
        programs=[program('acme', 'Acme', identifier='1'), program('beta', 'Beta', identifier='2')],
        scopes={
            'acme': [scope('11', 'URL', 'app.acme.test'), scope('12', 'WILDCARD', '*.acme.test')],
            'beta': [scope('21', 'GOOGLE_PLAY_APP_ID', 'test.beta.app')],
        },
    )
    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'}).json()

    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    ids = {item['handle']: item['id'] for item in client.get(f'{BASE}/directory').json()['items']}

    for program_id in ids.values():
        assert client.post(f'{BASE}/programs/{program_id}/refresh').status_code == 200

    return server, ids


def test_directory_filters_on_asset_types_and_scope_changes(client: TestClient) -> None:
    server, ids = setup(client)

    assert handles(client, asset_type='wildcard') == ['acme']
    assert handles(client, asset_type='GOOGLE_PLAY_APP_ID') == ['beta']
    assert client.get(f'{BASE}/directory').json()['items'][0]['asset_types'] == ['URL', 'WILDCARD']
    assert handles(client, changed_days=7) == []

    server.scopes['acme'] = [scope('11', 'URL', 'app.acme.test')]
    client.post(f'{BASE}/programs/{ids["acme"]}/refresh')

    assert handles(client, changed_days=7) == ['acme']
    assert handles(client, asset_type='WILDCARD') == []
    assert handles(client, review=False) == ['acme', 'beta']


def test_policy_versions_and_notes(client: TestClient) -> None:
    server, ids = setup(client)
    acme = ids['acme']

    first = client.get(f'{BASE}/programs/{acme}/policy-history').json()

    assert len(first) == 1 and first[0]['text'].startswith('# Acme policy')

    client.post(f'{BASE}/programs/{acme}/refresh')
    assert len(client.get(f'{BASE}/programs/{acme}/policy-history').json()) == 1

    server.programs[0]['attributes']['policy'] = '# Acme policy\n\nNo denial of service. No social engineering.'
    client.post(f'{BASE}/programs/{acme}/refresh')
    history = client.get(f'{BASE}/programs/{acme}/policy-history').json()

    assert [item['text'].endswith('No social engineering.') for item in history] == [True, False]

    assert client.patch(f'{BASE}/programs/{acme}', json={'notes': 'Login at /sso; staging is out of scope.'}).status_code == 200
    assert client.get(f'{BASE}/programs/{acme}').json()['notes'] == 'Login at /sso; staging is out of scope.'

    client.patch(f'{BASE}/programs/{acme}', json={'notes': ''})
    assert client.get(f'{BASE}/programs/{acme}').json()['notes'] is None
    assert client.get(f'{BASE}/programs/999999/policy-history').status_code == 404


def test_saved_views_round_trip(client: TestClient) -> None:
    setup(client)

    created = client.post(f'{BASE}/views', json={'name': 'Fresh wildcards', 'query': {'asset_type': 'WILDCARD', 'changed_days': 30, 'sort': 'scope', 'order': 'desc'}})

    assert created.status_code == 201, created.text
    view = created.json()

    assert view['query'] == {'search': None, 'submissions': None, 'bounties': None, 'watched': None, 'account_id': None, 'visibility': None, 'listed': None, 'in_use': None, 'reported': None, 'flags': None, 'asset_type': 'WILDCARD', 'changed_days': 30, 'review': None, 'sort': 'scope', 'order': 'desc'}
    assert client.post(f'{BASE}/views', json={'name': 'fresh wildcards', 'query': {}}).status_code == 409

    client.post(f'{BASE}/views', json={'name': 'All', 'query': {}})
    pinned = client.patch(f'{BASE}/views/{view["id"]}', json={'pinned': True, 'name': 'Wildcards'}).json()

    assert pinned['pinned'] is True and pinned['name'] == 'Wildcards'
    assert [item['name'] for item in client.get(f'{BASE}/views').json()] == ['Wildcards', 'All']
    assert client.delete(f'{BASE}/views/{view["id"]}').status_code == 204
    assert [item['name'] for item in client.get(f'{BASE}/views').json()] == ['All']


def test_agents_are_refused(client: TestClient) -> None:
    headers = bearer(default_token(client))

    assert client.get(f'{BASE}/views', headers=headers).status_code == 403
    assert client.post(f'{BASE}/views', json={'name': 'x', 'query': {}}, headers=headers).status_code == 403
    assert client.get(f'{BASE}/programs/1/policy-history', headers=headers).status_code == 403
