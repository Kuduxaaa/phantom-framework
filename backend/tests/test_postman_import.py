"""
Turning a Postman collection into request definitions: the pure parser
(`core/collections/postman_import.py`) and the collection it creates
through the REST route and the MCP tool.
"""

import json

import pytest

from fastapi.testclient import TestClient

from app.core.collections.postman_import import MAX_REQUESTS, collection_items
from app.core.exceptions import InvalidValueError
from tests.test_mcp import tool, tool_error


COLLECTION = {
    'info': {'name': 'Pets', 'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json'},
    'variable': [{'key': 'host', 'value': 'api.pets.test'}],
    'item': [
        {
            'name': 'Pets',
            'item': [
                {
                    'name': 'List pets',
                    'request': {
                        'method': 'GET',
                        'url': {'raw': 'https://{{host}}/pets?limit=10', 'protocol': 'https', 'host': ['{{host}}'], 'path': ['pets'], 'query': [{'key': 'limit', 'value': '10'}]},
                    },
                },
                {
                    'name': 'Create a pet',
                    'request': {
                        'method': 'POST',
                        'header': [{'key': 'X-Trace', 'value': 'abc'}],
                        'url': 'https://{{host}}/pets',
                        'body': {'mode': 'raw', 'raw': '{"name": "Rex"}', 'options': {'raw': {'language': 'json'}}},
                    },
                },
            ],
        },
        {
            'name': 'Ping',
            'request': 'https://{{host}}/ping',
        },
    ],
}


def base() -> str:
    return '/api/v1/collections'


def test_folders_variables_headers_and_body_become_raw_requests() -> None:
    items = {item.name: item for item in collection_items(json.dumps(COLLECTION))}

    assert set(items) == {'Pets / List pets', 'Pets / Create a pet', 'Ping'}

    listing = items['Pets / List pets']
    assert listing.scheme == 'https' and listing.host == 'api.pets.test'
    assert listing.raw == 'GET /pets?limit=10 HTTP/1.1\r\nHost: api.pets.test\r\n\r\n'

    created = items['Pets / Create a pet']
    assert created.raw == 'POST /pets HTTP/1.1\r\nHost: api.pets.test\r\nX-Trace: abc\r\nContent-Type: application/json\r\n\r\n{"name": "Rex"}'

    ping = items['Ping']
    assert ping.raw == 'GET /ping HTTP/1.1\r\nHost: api.pets.test\r\n\r\n'


def test_not_a_collection_or_not_absolute() -> None:
    for content in ('not json', '{}', '{"info": {}}', json.dumps({'info': {'name': 'x'}, 'item': [{'name': 'a', 'request': {'method': 'GET', 'url': '/relative'}}]})):
        with pytest.raises(InvalidValueError):
            collection_items(content)

    with pytest.raises(InvalidValueError, match='bytes'):
        collection_items('x' * 10_000_001)


def test_more_than_max_requests_is_refused() -> None:
    items = [{'name': f'r{index}', 'request': {'method': 'GET', 'url': 'https://x.test/a'}} for index in range(MAX_REQUESTS + 1)]

    with pytest.raises(InvalidValueError, match='500'):
        collection_items(json.dumps({'info': {'name': 'x'}, 'item': items}))


def test_dry_run_previews_without_creating_a_collection(client: TestClient, workspace: dict) -> None:
    preview = client.post(f'{base()}/import-postman', params={'name': 'Pets', 'dry_run': True}, files={'file': ('pets.postman_collection.json', json.dumps(COLLECTION).encode())}).json()

    assert preview['dry_run'] is True and preview['requests'] == 3 and preview['collection'] is None
    assert set(preview['preview']) == {'Pets / List pets', 'Pets / Create a pet', 'Ping'}
    assert client.get(base()).json() == []


def test_confirming_creates_the_collection_with_its_requests(client: TestClient, workspace: dict) -> None:
    result = client.post(f'{base()}/import-postman', params={'name': 'Pets API', 'description': 'Imported'}, files={'file': ('pets.json', json.dumps(COLLECTION).encode())}).json()

    assert result['dry_run'] is False and result['requests'] == 3
    assert result['collection']['name'] == 'Pets API' and result['collection']['item_count'] == 3
    assert {item['name'] for item in result['collection']['items']} == {'Pets / List pets', 'Pets / Create a pet', 'Ping'}


def test_a_relative_url_is_refused(client: TestClient, workspace: dict) -> None:
    bad = {'info': {'name': 'x'}, 'item': [{'name': 'a', 'request': {'method': 'GET', 'url': '/relative'}}]}

    assert client.post(f'{base()}/import-postman', params={'name': 'X', 'dry_run': True}, files={'file': ('x.json', json.dumps(bad).encode())}).status_code == 422


def test_agents_import_through_the_mcp_tool(client: TestClient, workspace: dict) -> None:
    preview = tool(client, 'collection_import_postman', name='Pets', content=json.dumps(COLLECTION), dry_run=True)

    assert preview['dry_run'] is True and preview['requests'] == 3 and preview.get('collection') is None

    created = tool(client, 'collection_import_postman', name='Pets', content=json.dumps(COLLECTION))

    assert created['collection']['item_count'] == 3
    assert tool_error(client, 'collection_import_postman', name='X', content='not a collection')['code'] == 'invalid_value'
