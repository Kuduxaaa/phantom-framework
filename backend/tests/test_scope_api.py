"""
Scope entries through the API: entries follow the workspace's scope rules,
URL prefixes authorise only their path, app entries authorise nothing,
dates apply, agents only narrow, the policy version moves with the
scope in effect, and resolved addresses in excluded networks are refused.
"""

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.intruder_support import target_server
from tests.test_mcp import tool, tool_error


def entries_url() -> str:
    return '/api/v1/scope/entries'


def add(client: TestClient, status: int = 201, **entry) -> dict:
    response = client.post(entries_url(), json=entry)

    assert response.status_code == status, response.text

    return response.json()


def replay(client: TestClient, url: str):
    return client.post('/api/v1/replay', json={'method': 'GET', 'url': url, 'headers': []})


def test_entries_mirror_the_workspace_scope(client: TestClient, workspace: dict) -> None:
    listed = client.get(entries_url()).json()

    assert [(item['value'], item['kind'], item['effect'], item['in_effect']) for item in listed] == [('127.0.0.1', 'ip', 'include', True)]

    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['127.0.0.1', 'lab.test'], 'out': ['admin.lab.test']}})
    values = {(item['value'], item['effect']) for item in client.get(entries_url()).json()}

    assert values == {('127.0.0.1', 'include'), ('lab.test', 'include'), ('admin.lab.test', 'exclude')}


def test_scope_check_reports_whether_an_address_is_in_scope(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1'], 'out': ['admin.lab.test']}})

    def check(url: str) -> dict:
        response = client.get('/api/v1/scope/check', params={'url': url})

        assert response.status_code == 200, response.text

        return response.json()

    assert check('http://127.0.0.1:8198') == {'enabled': True, 'in_scope': True, 'reason': None}

    refused = check('https://example.com')

    assert refused['enabled'] is True and refused['in_scope'] is False and refused['reason']
    assert check('')['in_scope'] is True

    client.patch('/api/v1/workspace', json={'scope_enabled': False})
    off = check('https://example.com')

    assert off['enabled'] is False and off['in_scope'] is True


def test_url_prefixes_and_app_entries(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Partner', 'target_domain': 'partner.test', 'scope_enabled': True, 'scope_rules': {'in': ['partner.test'], 'out': []}})
    entries = client.get(entries_url()).json()
    client.delete(f'{entries_url()}/{entries[0]["id"]}')

    with target_server() as server:
        base = f'http://127.0.0.1:{server.port}'
        add(client, value=f'{base}/r/', note='Only the /r/ API is in scope', eligibility='eligible')
        add(client, value='com.example.partner', kind='app', eligibility='eligible')

        inside = replay(client, f'{base}/r/a')
        outside = replay(client, f'{base}/slow?ms=1')

    assert inside.status_code == 200, inside.text
    assert outside.status_code == 422 and outside.json()['error']['code'] == 'out_of_scope'

    scope = client.get('/api/v1/workspace').json()['scope_rules']

    assert scope['in_urls'] == [f'{base}/r/'] and scope['in'] == []
    assert client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).status_code == 201


def test_dates_and_versions(client: TestClient, workspace: dict) -> None:
    before = client.get('/api/v1/engagement').json()['policy_version']
    tomorrow = (date.today() + timedelta(days=2)).isoformat()

    later = add(client, value='beta.lab.test', starts_on=tomorrow)

    assert later['in_effect'] is False
    assert 'beta.lab.test' not in client.get('/api/v1/workspace').json()['scope_rules']['in']
    assert client.get('/api/v1/engagement').json()['policy_version'] == before

    add(client, value='lab.test')

    assert client.get('/api/v1/engagement').json()['policy_version'] == before + 1
    assert client.patch(f'{entries_url()}/{later["id"]}', json={'starts_on': None}).json()['in_effect'] is True
    assert add(client, status=422, value='*bad.test', kind='wildcard')['error']['code'] == 'invalid_value'


def test_agents_only_narrow(client: TestClient, workspace: dict) -> None:
    excluded = tool(client, 'scope_exclude', value='10.9.9.9', note='Internal')
    included = add(client, value='lab.test')

    assert excluded['effect'] == 'exclude' and excluded['actor'] == 'agent'
    assert tool_error(client, 'scope_entry_remove', entry_id=excluded['id'])['code'] == 'permission_denied'
    assert tool(client, 'scope_entry_remove', entry_id=included['id']) == {'removed': included['id']}
    assert [item['value'] for item in tool(client, 'scope_entries')['entries'] if item['effect'] == 'exclude'] == ['10.9.9.9']


def test_names_resolving_into_excluded_networks_are_refused(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Local', 'target_domain': 'localhost', 'scope_enabled': True, 'scope_rules': {'in': ['localhost'], 'out': ['127.0.0.0/8']}})

    with target_server() as server:
        refused = replay(client, f'http://localhost:{server.port}/r/a')

    assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'
