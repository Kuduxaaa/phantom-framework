"""
Turning an OpenAPI or Swagger description into request definitions: the
pure parser (`core/collections/openapi_import.py`) and the collection it
creates through the REST route and the MCP tool.
"""

import pytest

from fastapi.testclient import TestClient

from app.core.collections.openapi_import import MAX_OPERATIONS, collection_items
from app.core.exceptions import InvalidValueError
from tests.test_mcp import tool, tool_error


DOCUMENT = """
openapi: 3.0.0
info: {title: Shop API}
servers:
  - url: https://api.shop.test/v2
paths:
  /users/{userId}:
    parameters: [{name: userId, in: path}]
    get:
      operationId: getUser
      parameters: [{name: fields, in: query}, {name: X-Trace, in: header}]
    post:
      summary: Create a user
      requestBody: {content: {application/json: {schema: {type: object}}}}
  /ping:
    get: {}
"""

SWAGGER = '{"swagger": "2.0", "host": "legacy.shop.test", "basePath": "/api", "schemes": ["http"], "paths": {"/ping": {"get": {}}}}'


def base() -> str:
    return '/api/v1/collections'


def test_an_operation_becomes_a_raw_request_with_its_parameters() -> None:
    """
    A query or header parameter is an empty value to fill in; a path
    parameter stays in the path as written; a declared request body
    becomes a JSON placeholder, and only then.
    """
    items = {item.name: item for item in collection_items(DOCUMENT)}

    assert set(items) == {'getUser', 'Create a user', 'GET /v2/ping'}

    get_user = items['getUser']
    assert get_user.scheme == 'https' and get_user.host == 'api.shop.test' and get_user.port == 443
    assert get_user.raw == 'GET /v2/users/{userId}?fields= HTTP/1.1\r\nHost: api.shop.test\r\nX-Trace: \r\n\r\n'

    created = items['Create a user']
    assert created.raw == 'POST /v2/users/{userId} HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{}'

    ping = items['GET /v2/ping']
    assert ping.raw == 'GET /v2/ping HTTP/1.1\r\nHost: api.shop.test\r\n\r\n'


def test_swagger_2_and_a_missing_base_url() -> None:
    """
    A Swagger 2 description's scheme, host and basePath give the base
    URL; a description with neither needs `base_url`.
    """
    items = collection_items(SWAGGER)

    assert len(items) == 1 and items[0].scheme == 'http' and items[0].host == 'legacy.shop.test' and items[0].raw.startswith('GET /api/ping')

    with pytest.raises(InvalidValueError, match='base_url'):
        collection_items('{"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}')

    assert collection_items('{"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}', given_base='https://x.test')[0].host == 'x.test'


def test_not_a_description_or_too_large() -> None:
    for content in ('just: text', '{"paths": {}}', '{"openapi": "3.0.0"}'):
        with pytest.raises(InvalidValueError):
            collection_items(content)

    with pytest.raises(InvalidValueError, match='bytes'):
        collection_items('x' * 10_000_001)


def test_more_than_max_operations_is_refused() -> None:
    paths = ''.join(f'  /p{index}:\n    get: {{}}\n' for index in range(MAX_OPERATIONS + 1))

    with pytest.raises(InvalidValueError, match='500'):
        collection_items(f'openapi: 3.0.0\nservers: [{{url: https://x.test}}]\npaths:\n{paths}')


def test_dry_run_previews_without_creating_a_collection(client: TestClient, workspace: dict) -> None:
    preview = client.post(f'{base()}/import-openapi', params={'name': 'Shop', 'dry_run': True}, files={'file': ('shop.yaml', DOCUMENT.encode())}).json()

    assert preview['dry_run'] is True and preview['operations'] == 3 and preview['collection'] is None
    assert set(preview['preview']) == {'getUser', 'Create a user', 'GET /v2/ping'}
    assert client.get(base()).json() == []


def test_confirming_creates_the_collection_with_its_requests(client: TestClient, workspace: dict) -> None:
    result = client.post(f'{base()}/import-openapi', params={'name': 'Shop API', 'description': 'Imported'}, files={'file': ('shop.yaml', DOCUMENT.encode())}).json()

    assert result['dry_run'] is False and result['operations'] == 3
    assert result['collection']['name'] == 'Shop API' and result['collection']['description'] == 'Imported' and result['collection']['item_count'] == 3
    assert {item['name'] for item in result['collection']['items']} == {'getUser', 'Create a user', 'GET /v2/ping'}
    assert [row['name'] for row in client.get(base()).json()] == ['Shop API']


def test_a_swagger_file_without_a_server_needs_base_url(client: TestClient, workspace: dict) -> None:
    no_base = '{"openapi": "3.0.0", "paths": {"/a": {"get": {}}}}'

    assert client.post(f'{base()}/import-openapi', params={'name': 'X', 'dry_run': True}, files={'file': ('x.json', no_base.encode())}).status_code == 422

    with_base = client.post(f'{base()}/import-openapi', params={'name': 'X', 'base_url': 'https://x.test', 'dry_run': True}, files={'file': ('x.json', no_base.encode())}).json()
    assert with_base['operations'] == 1


def test_agents_import_through_the_mcp_tool(client: TestClient, workspace: dict) -> None:
    preview = tool(client, 'collection_import_openapi', name='Shop', content=DOCUMENT, dry_run=True)

    assert preview['dry_run'] is True and preview['operations'] == 3 and preview.get('collection') is None

    created = tool(client, 'collection_import_openapi', name='Shop', content=DOCUMENT)

    assert created['collection']['item_count'] == 3
    assert tool_error(client, 'collection_import_openapi', name='X', content='not a description')['code'] == 'invalid_value'
