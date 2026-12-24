"""
The scope switch: off by default and then nothing is refused, on it
holds, only the user turns it off, and work Phantom starts by itself
keeps to the workspace's targets either way.
"""

from fastapi.testclient import TestClient

from app.core.scope import ScopePolicy
from app.repositories.reach import around, scan_policy
from tests.intruder_support import target_server
from tests.test_mcp import tool, tool_error


WORKSPACES = '/api/v1/workspace'


def create(client: TestClient, **values) -> dict:
    response = client.patch(WORKSPACES, json={'name': 'Any', 'target_domain': 'example.test', **values})

    assert response.status_code == 200, response.text

    return response.json()


def replay(client: TestClient, url: str):
    return client.post('/api/v1/replay', json={'method': 'GET', 'url': url, 'headers': []})


def test_a_new_workspace_reaches_any_host_until_scope_is_on(client: TestClient) -> None:
    workspace = create(client)

    assert workspace['scope_enabled'] is False and workspace['scope_rules']['in'] == []

    with target_server() as server:
        url = f'http://127.0.0.1:{server.port}/r/a'

        assert client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).status_code == 201
        assert replay(client, url).status_code == 200

        on = client.patch(WORKSPACES, json={'scope_enabled': True}).json()
        refused = replay(client, url)

        assert on['scope_enabled'] is True
        assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'

        client.patch(WORKSPACES, json={'scope_enabled': False})

        assert replay(client, url).status_code == 200

    flows = client.get('/api/v1/flows').json()
    rows = flows['items'] if isinstance(flows, dict) else flows

    assert rows and all(row['in_scope'] for row in rows)



def test_an_emptied_scope_closes_instead_of_opening(client: TestClient, workspace: dict) -> None:
    client.patch(WORKSPACES, json={'scope_rules': {'in': [], 'out': []}})

    refused = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'})

    assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'


def test_what_is_not_a_host_is_refused_without_a_scope(client: TestClient) -> None:
    create(client)

    assert client.post('/api/v1/targets', json={'identifier': 'not a host'}).status_code == 422


def test_an_agent_turns_the_scope_on_but_not_off(client: TestClient, workspace: dict) -> None:
    refused = tool_error(client, 'workspace_update', scope_enabled=False)

    assert refused['code'] == 'permission_denied'
    assert client.get(WORKSPACES).json()['scope_enabled'] is True

    create(client, scope_enabled=False)

    assert tool(client, 'workspace_update', scope_enabled=True)['scope_enabled'] is True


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
