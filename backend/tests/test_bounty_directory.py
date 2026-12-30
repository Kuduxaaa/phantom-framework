"""
The program directory: a page with the total, HackerOne's program
facts as columns, filters on them and sorting with empty values last.
"""

from fastapi.testclient import TestClient

from tests.bounty_fixtures import HackerOneFixture, program


BASE = '/api/v1/bounty'


def handles(client: TestClient, **params: object) -> list:
    return [item['handle'] for item in client.get(f'{BASE}/directory', params=params).json()['items']]


def test_directory_pages_filters_and_sorts(client: TestClient) -> None:
    server = HackerOneFixture(programs=[
        program('acme', 'Acme', identifier='1', gold_standard_safe_harbor=True, fast_payments=True, number_of_reports_for_user=3, bounty_earned_for_user=1500.0),
        program('beta', 'Beta', identifier='2', state='soft_launched', number_of_reports_for_user=0, bounty_earned_for_user=0.0),
        program('core', 'Core', identifier='3', submission='paused', bounties=False),
    ], scopes={})
    client.app.state.container.bounty_transport = server.transport()
    account = client.post(f'{BASE}/accounts', json={'label': 'Main', 'username': 'alice', 'token': 'tok-123'}).json()

    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    page = client.get(f'{BASE}/directory', params={'limit': 2}).json()

    assert page['total'] == 3
    assert [item['handle'] for item in page['items']] == ['acme', 'beta']
    assert page['items'][0]['safe_harbor'] is True and page['items'][0]['my_earned'] == 1500.0
    assert page['items'][0]['started_at'].startswith('2024-01-01')

    assert handles(client, offset=2) == ['core']
    assert handles(client, flags=['safe_harbor', 'fast_payments']) == ['acme']
    assert handles(client, reported=True) == ['acme']
    assert handles(client, visibility='private') == ['beta']
    assert handles(client, sort='earned', order='desc') == ['acme', 'beta', 'core']
    assert handles(client, search='CM') == ['acme']
    assert handles(client, search='%') == handles(client, search='a_me') == []
    assert client.get(f'{BASE}/directory', params={'sort': 'nope'}).status_code == 422
