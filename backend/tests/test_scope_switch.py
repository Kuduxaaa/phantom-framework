"""
The scope switch: off by default and then nothing is refused, on it
holds, only the user turns it off, and work Phantom starts by itself
keeps to the vault's targets either way.
"""

from fastapi.testclient import TestClient

from app.core.scope import ScopePolicy
from app.repositories.reach import around, scan_policy
from tests.intruder_support import target_server
from tests.test_mcp import tool, tool_error


VAULTS = '/api/v1/vaults'


def create(client: TestClient, **values) -> dict:
    response = client.post(VAULTS, json={'name': 'Any', 'target_domain': 'example.test', **values})

    assert response.status_code == 201, response.text

    return response.json()


def replay(client: TestClient, vault_id: int, url: str):
    return client.post(f'{VAULTS}/{vault_id}/replay', json={'method': 'GET', 'url': url, 'headers': []})


def test_a_new_vault_reaches_any_host_until_scope_is_on(client: TestClient) -> None:
    vault = create(client)

    assert vault['scope_enabled'] is False and vault['scope_rules']['in'] == ['example.test', '*.example.test']

    with target_server() as server:
        url = f'http://127.0.0.1:{server.port}/r/a'

        assert client.post(f'{VAULTS}/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).status_code == 201
        assert replay(client, vault['id'], url).status_code == 200

        on = client.patch(f'{VAULTS}/{vault["id"]}', json={'scope_enabled': True}).json()
        refused = replay(client, vault['id'], url)

        assert on['scope_enabled'] is True
        assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'

        client.patch(f'{VAULTS}/{vault["id"]}', json={'scope_enabled': False})

        assert replay(client, vault['id'], url).status_code == 200

    flows = client.get(f'{VAULTS}/{vault["id"]}/flows').json()
    rows = flows['items'] if isinstance(flows, dict) else flows

    assert rows and all(row['in_scope'] for row in rows)


def test_rules_given_with_a_vault_turn_its_scope_on(client: TestClient) -> None:
    assert create(client, scope_rules={'in': ['only.test'], 'out': []})['scope_enabled'] is True
    assert create(client, scope_rules={'in': ['only.test'], 'out': []}, scope_enabled=False)['scope_enabled'] is False
    assert create(client, scope_rules={'in': [], 'out': []})['scope_enabled'] is False


def test_an_emptied_scope_closes_instead_of_opening(client: TestClient, vault: dict) -> None:
    client.patch(f'{VAULTS}/{vault["id"]}', json={'scope_rules': {'in': [], 'out': []}})

    refused = client.post(f'{VAULTS}/{vault["id"]}/targets', json={'identifier': '127.0.0.1'})

    assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'


def test_what_is_not_a_host_is_refused_without_a_scope(client: TestClient) -> None:
    vault = create(client)

    assert client.post(f'{VAULTS}/{vault["id"]}/targets', json={'identifier': 'not a host'}).status_code == 422


def test_an_agent_turns_the_scope_on_but_not_off(client: TestClient, vault: dict) -> None:
    refused = tool_error(client, 'vault_update', vault_id=vault['id'], scope_enabled=False)

    assert refused['code'] == 'permission_denied'
    assert client.get(f'{VAULTS}/{vault["id"]}').json()['scope_enabled'] is True

    open_vault = create(client)

    assert tool(client, 'vault_update', vault_id=open_vault['id'], scope_enabled=True)['scope_enabled'] is True


def test_a_scan_without_a_scope_stays_on_its_site() -> None:
    off = ScopePolicy.from_rules({'enabled': False})
    bounds = scan_policy(off, 'www.shop.test')

    assert all(bounds.allows(f'https://{host}/') for host in ('www.shop.test', 'shop.test', 'api.shop.test'))
    assert not bounds.allows('https://elsewhere.test/') and not bounds.allows('https://notshop.test/')
    assert not scan_policy(off, '10.0.0.5').allows('http://10.0.0.6/')

    on = ScopePolicy.from_rules({'in': ['shop.test']})

    assert scan_policy(on, 'shop.test') is on


def test_targets_bound_what_phantom_starts_by_itself() -> None:
    own = around(['shop.test', '::1', '*.wild.test'])

    assert own.allows('https://api.shop.test/') and own.allows('http://[::1]:8080/') and own.allows('https://a.wild.test/')
    assert not own.allows('https://cdn.test/') and not around([]).allows('https://shop.test/')
