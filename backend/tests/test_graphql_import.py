"""
Turning a GraphQL introspection result into request definitions: the
pure parser (`core/collections/graphql_import.py`) and the collection
it creates through the REST route and the MCP tool.
"""

import json

import pytest

from fastapi.testclient import TestClient

from app.core.collections.graphql_import import MAX_OPERATIONS, collection_items
from app.core.exceptions import InvalidValueError
from tests.test_mcp import tool, tool_error


def scalar(name: str) -> dict:
    return {'kind': 'SCALAR', 'name': name}


SCHEMA = {
    'data': {
        '__schema': {
            'queryType': {'name': 'Query'},
            'mutationType': {'name': 'Mutation'},
            'types': [
                {'name': 'String', 'kind': 'SCALAR'},
                {'name': 'Int', 'kind': 'SCALAR'},
                {'name': 'Boolean', 'kind': 'SCALAR'},
                {'name': 'ID', 'kind': 'SCALAR'},
                {
                    'name': 'Query', 'kind': 'OBJECT',
                    'fields': [
                        {'name': 'ping', 'type': scalar('String'), 'args': [
                            {'name': 'loud', 'type': {'kind': 'NON_NULL', 'ofType': scalar('Boolean')}, 'defaultValue': 'false'},
                        ]},
                        {'name': 'user', 'type': {'kind': 'OBJECT', 'name': 'User'}, 'args': [
                            {'name': 'id', 'type': {'kind': 'NON_NULL', 'ofType': scalar('ID')}, 'defaultValue': None},
                        ]},
                        {'name': 'byStatus', 'type': {'kind': 'LIST', 'ofType': {'kind': 'OBJECT', 'name': 'Post'}}, 'args': [
                            {'name': 'status', 'type': {'kind': 'NON_NULL', 'ofType': {'kind': 'ENUM', 'name': 'Status'}}, 'defaultValue': None},
                            {'name': 'limit', 'type': {'kind': 'NON_NULL', 'ofType': scalar('Int')}, 'defaultValue': None},
                        ]},
                        {'name': 'search', 'type': {'kind': 'UNION', 'name': 'SearchResult'}, 'args': []},
                        {'name': 'orphan', 'type': {'kind': 'OBJECT', 'name': 'Node'}, 'args': []},
                    ],
                },
                {
                    'name': 'Mutation', 'kind': 'OBJECT',
                    'fields': [
                        {'name': 'createPost', 'type': {'kind': 'OBJECT', 'name': 'Post'}, 'args': [
                            {'name': 'input', 'type': {'kind': 'NON_NULL', 'ofType': {'kind': 'INPUT_OBJECT', 'name': 'PostInput'}}, 'defaultValue': None},
                        ]},
                    ],
                },
                {
                    'name': 'User', 'kind': 'OBJECT',
                    'fields': [
                        {'name': 'id', 'type': {'kind': 'NON_NULL', 'ofType': scalar('ID')}, 'args': []},
                        {'name': 'name', 'type': scalar('String'), 'args': []},
                        {'name': 'friend', 'type': {'kind': 'OBJECT', 'name': 'User'}, 'args': []},
                    ],
                },
                {
                    'name': 'Post', 'kind': 'OBJECT',
                    'fields': [
                        {'name': 'id', 'type': {'kind': 'NON_NULL', 'ofType': scalar('ID')}, 'args': []},
                        {'name': 'title', 'type': scalar('String'), 'args': []},
                    ],
                },
                {'name': 'PostInput', 'kind': 'INPUT_OBJECT', 'inputFields': []},
                {'name': 'Status', 'kind': 'ENUM', 'enumValues': [{'name': 'ACTIVE'}, {'name': 'DONE'}]},
                {'name': 'SearchResult', 'kind': 'UNION', 'possibleTypes': [{'name': 'User'}, {'name': 'Post'}]},
                {'name': 'Node', 'kind': 'OBJECT', 'fields': [{'name': 'self', 'type': {'kind': 'OBJECT', 'name': 'Node'}, 'args': []}]},
            ],
        },
    },
}

DOCUMENT = json.dumps(SCHEMA)


def base() -> str:
    return '/api/v1/collections'


def test_a_root_field_becomes_a_post_with_a_minimal_selection() -> None:
    """
    A scalar-returning field needs no selection; an object-returning
    one gets the first field of its own that is a scalar or enum, an
    argument with no default becomes a typed placeholder, and one with
    a default is left out.
    """

    items = {item.name: item for item in collection_items(DOCUMENT, 'https://api.test/graphql')}

    assert set(items) == {'ping', 'user', 'byStatus', 'createPost'}

    ping = items['ping']
    assert ping.scheme == 'https' and ping.host == 'api.test' and ping.port == 443
    assert ping.raw == 'POST /graphql HTTP/1.1\r\nHost: api.test\r\nContent-Type: application/json\r\n\r\n' + json.dumps({'query': 'query { ping }'})

    assert items['user'].raw.endswith(json.dumps({'query': 'query { user(id: "") { id } }'}))
    assert items['byStatus'].raw.endswith(json.dumps({'query': 'query { byStatus(status: ACTIVE, limit: 0) { id } }'}))
    assert items['createPost'].raw.endswith(json.dumps({'query': 'mutation { createPost(input: {}) { id } }'}))


def test_a_field_with_no_reachable_leaf_is_left_out() -> None:
    """
    A union (no fields of its own in introspection) and a type whose
    only field cycles back to itself both have nothing this can
    safely select, so neither becomes an operation.
    """

    items = {item.name for item in collection_items(DOCUMENT, 'https://api.test/graphql')}

    assert 'search' not in items and 'orphan' not in items


def test_no_base_url_or_not_an_introspection_result() -> None:
    with pytest.raises(InvalidValueError, match='base_url'):
        collection_items(DOCUMENT, '')

    for content in ('just text', '{}', '{"data": {}}', json.dumps({'data': {'__schema': {'types': 'not-a-list'}}})):
        with pytest.raises(InvalidValueError):
            collection_items(content, 'https://api.test/graphql')

    with pytest.raises(InvalidValueError, match='bytes'):
        collection_items('x' * 10_000_001, 'https://api.test/graphql')


def test_more_than_max_operations_is_refused() -> None:
    fields = [{'name': f'p{index}', 'type': scalar('String'), 'args': []} for index in range(MAX_OPERATIONS + 1)]
    schema = {'__schema': {'queryType': {'name': 'Query'}, 'types': [{'name': 'Query', 'kind': 'OBJECT', 'fields': fields}]}}

    with pytest.raises(InvalidValueError, match='500'):
        collection_items(json.dumps(schema), 'https://api.test/graphql')


def test_dry_run_previews_without_creating_a_collection(client: TestClient, workspace: dict) -> None:
    preview = client.post(f'{base()}/import-graphql', params={'name': 'Shop', 'base_url': 'https://api.test/graphql', 'dry_run': True}, files={'file': ('schema.json', DOCUMENT.encode())}).json()

    assert preview['dry_run'] is True and preview['operations'] == 4 and preview['collection'] is None
    assert set(preview['preview']) == {'ping', 'user', 'byStatus', 'createPost'}
    assert client.get(base()).json() == []


def test_confirming_creates_the_collection_with_its_requests(client: TestClient, workspace: dict) -> None:
    result = client.post(
        f'{base()}/import-graphql', params={'name': 'Shop API', 'base_url': 'https://api.test/graphql', 'description': 'Imported'}, files={'file': ('schema.json', DOCUMENT.encode())},
    ).json()

    assert result['dry_run'] is False and result['operations'] == 4
    assert result['collection']['name'] == 'Shop API' and result['collection']['description'] == 'Imported' and result['collection']['item_count'] == 4
    assert {item['name'] for item in result['collection']['items']} == {'ping', 'user', 'byStatus', 'createPost'}
    assert [row['name'] for row in client.get(base()).json()] == ['Shop API']


def test_without_base_url_is_refused(client: TestClient, workspace: dict) -> None:
    assert client.post(f'{base()}/import-graphql', params={'name': 'X', 'dry_run': True}, files={'file': ('x.json', DOCUMENT.encode())}).status_code == 422


def test_agents_import_through_the_mcp_tool(client: TestClient, workspace: dict) -> None:
    preview = tool(client, 'collection_import_graphql', name='Shop', content=DOCUMENT, base_url='https://api.test/graphql', dry_run=True)

    assert preview['dry_run'] is True and preview['operations'] == 4 and preview.get('collection') is None

    created = tool(client, 'collection_import_graphql', name='Shop', content=DOCUMENT, base_url='https://api.test/graphql')

    assert created['collection']['item_count'] == 4
    assert tool_error(client, 'collection_import_graphql', name='X', content='not a description', base_url='https://api.test/graphql')['code'] == 'invalid_value'
