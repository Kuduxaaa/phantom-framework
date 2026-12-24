"""
Assets show the scope items of the workspace's bug bounty program that name
their host: exact URL hosts, wildcards and CIDR ranges match, exclusions
are shown too, and other workspace' programs are never consulted.
"""

from fastapi.testclient import TestClient

from app.core.bounty.match import matching_items, names_host
from tests.annotations_support import workspace_url
from tests.bounty_fixtures import HackerOneFixture, program, scope


BASE = '/api/v1/bounty'


def test_matching_rules() -> None:
    items = [
        {'identifier': 'https://api.acme.test/v1', 'asset_type': 'URL', 'in_scope': True},
        {'identifier': '*.acme.test', 'asset_type': 'WILDCARD', 'in_scope': True},
        {'identifier': 'legacy.acme.test', 'asset_type': 'URL', 'in_scope': False},
        {'identifier': '10.0.0.0/24', 'asset_type': 'CIDR', 'in_scope': True},
        {'identifier': 'com.acme.app', 'asset_type': 'GOOGLE_PLAY_APP_ID', 'in_scope': True},
    ]

    assert [item['identifier'] for item in matching_items(items, 'api.acme.test')] == ['https://api.acme.test/v1', '*.acme.test']
    assert [item['identifier'] for item in matching_items(items, 'legacy.acme.test')] == ['*.acme.test', 'legacy.acme.test']
    assert names_host(items[3], '10.0.0.7') and not names_host(items[3], '10.0.1.7')
    assert matching_items(items, 'acme.app') == []
    assert matching_items(items, None) == []


def test_asset_detail_lists_program_scope(client: TestClient) -> None:
    server = HackerOneFixture(
        programs = [program('acme', 'Acme', identifier='1')],
        scopes   = {'acme': [scope('10', 'URL', 'api.acme.test'), scope('11', 'WILDCARD', '*.acme.test'), scope('13', 'URL', 'legacy.acme.test', submission=False, bounty=False)]},
    )
    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'}).json()
    client.post(f'{BASE}/accounts/{account["id"]}/sync')
    acme = client.get(f'{BASE}/programs').json()[0]
    client.post(f'{BASE}/programs/{acme["id"]}/refresh')
    client.put(f'{BASE}/programs/{acme["id"]}/workspace', json={'confirm': True})

    asset = client.post(f'{workspace_url()}/assets', json={'type': 'subdomain', 'value': 'legacy.acme.test'}).json()
    detail = client.get(f'{workspace_url()}/assets/{asset["id"]}').json()

    assert {(item['identifier'], item['in_scope']) for item in detail['program_scope']} == {('*.acme.test', True), ('legacy.acme.test', False)}
    assert detail['program_scope'][0]['program'] == 'Acme'
