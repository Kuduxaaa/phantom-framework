"""
Request collections: create, add, reorder and remove definitions, export
and import round trip, workspace isolation, limits, and agents reading
masked definitions and adding new ones.
"""

from fastapi.testclient import TestClient

from tests.notes_support import JWT
from tests.test_mcp import tool, tool_error


def base() -> str:
    return '/api/v1/collections'


RAW = f'GET /api/me HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer {JWT}\r\n\r\n'


def test_definitions_round_trip_through_export_and_import(client: TestClient, workspace: dict) -> None:
    created = client.post(base(), json={'name': 'Account API', 'description': 'Profile endpoints'}).json()
    url = f'{base()}/{created["id"]}'

    first = client.post(f'{url}/items', json={'name': 'Me', 'raw': RAW, 'host': 'app.test', 'note': 'needs a session'}).json()
    second = client.post(f'{url}/items', json={'name': 'Logout', 'raw': 'POST /logout HTTP/1.1\r\nHost: app.test\r\n\r\n', 'host': 'app.test', 'settings': {'follow_redirects': True, 'timeout': 10, 'update_content_length': True}}).json()

    moved = client.patch(f'{url}/items/{second["id"]}', json={'position': 0}).json()
    detail = client.get(url).json()

    assert moved['position'] == 0 and [item['name'] for item in detail['items']] == ['Logout', 'Me'] and detail['item_count'] == 2
    assert detail['items'][0]['settings'] == {'follow_redirects': True, 'timeout': 10, 'update_content_length': True}

    exported = client.get(f'{url}/export').json()

    assert exported['format'] == 'phantom.collection/1' and 'id' not in exported['items'][0]

    imported = client.post(f'{base()}/import', json=exported).json()
    copy = client.get(f'{base()}/{imported["id"]}').json()

    assert imported['id'] != created['id'] and [item['raw'] for item in copy['items']] == [item['raw'] for item in detail['items']]
    assert client.post(f'{base()}/import', json={**exported, 'format': 'other/1'}).status_code == 422

    assert client.delete(f'{url}/items/{first["id"]}').status_code == 204
    assert [item['position'] for item in client.get(url).json()['items']] == [0]
    assert client.delete(url).status_code == 204
    assert client.get(url).status_code == 404


def test_agents_read_masked_definitions_and_add_new_ones(client: TestClient, workspace: dict) -> None:
    created = tool(client, 'collection_create', name='Agent set')
    added = tool(client, 'collection_add', collection_id=created['id'], name='Me', raw=RAW, host='app.test')
    read = tool(client, 'collection_get', collection_id=created['id'])

    assert added['actor'] == 'agent' and read['redacted'] is True
    assert JWT not in str(read) and '••••' in read['items'][0]['raw']
    assert tool_error(client, 'collection_add', collection_id=created['id'], name='Copy', raw=read['items'][0]['raw'])['code'] == 'invalid_value'
    assert [row['item_count'] for row in tool(client, 'collection_list')['collections']] == [1]
