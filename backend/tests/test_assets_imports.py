"""
Inventory imports: CSV and JSON rows, OpenAPI JSON and YAML, dry runs,
idempotent applies, malformed input and limits.
"""

import json

from fastapi.testclient import TestClient

from app.core.assets.limits import MAX_IMPORT_ROWS
from tests.assets_support import by_key, importing


CSV = (
    'type,value,method,owner\n'
    'subdomain,admin.shop.test,,team-a\n'
    'endpoint,https://admin.shop.test/users/7,DELETE,team-a\n'
    'service,db.shop.test:5432/postgres,,\n'
    'planet,mars,,\n'
    'service,no-port,,\n'
)

OPENAPI_YAML = """
openapi: 3.0.0
info: {title: Shop API, version: 2.1.0}
servers:
  - url: https://api.shop.test/v2
paths:
  /users/{userId}:
    parameters: [{name: userId, in: path}]
    get: {operationId: getUser, parameters: [{name: fields, in: query}]}
    delete: {}
  /orders:
    post: {}
"""


def test_csv_dry_run_then_apply_is_idempotent(client: TestClient) -> None:
    """
    A dry run previews and saves nothing; applying creates the rows,
    their parents and custom fields; re-importing adds nothing; bad rows
    are reported by number.
    """
    preview = importing(client, 'csv', CSV)

    assert preview['dry_run'] is True and preview['rows'] == 5 and preview['valid'] == 3 and preview['created'] == 0
    assert [error['row'] for error in preview['errors']] == [4, 5] and 'Unknown type' in preview['errors'][0]['message']
    assert by_key(client) == {}

    applied = importing(client, 'csv', CSV, dry_run=False)
    assets = by_key(client)
    again = importing(client, 'csv', CSV, dry_run=False)

    assert applied['created'] == len(assets) == preview['assets'] and again['created'] == 0 and again['existing'] == again['assets']
    assert {'subdomain admin.shop.test', 'domain shop.test', 'endpoint DELETE https://admin.shop.test:443/users/{id}', 'service db.shop.test:5432/postgres'} <= set(assets)
    assert assets['subdomain admin.shop.test']['custom_fields'] == {'owner': 'team-a'} and assets['subdomain admin.shop.test']['review'] == 'accepted'
    assert assets['subdomain admin.shop.test']['observation_count'] == 1 and assets['subdomain admin.shop.test']['origin'] == 'import'


def test_json_inventory_and_malformed_files(client: TestClient) -> None:
    """
    JSON lists and `{"assets": [...]}` import; non-JSON, wrong shapes,
    missing CSV columns and too many rows are refused whole.
    """
    content = json.dumps({'assets': [{'type': 'technology', 'value': 'Django', 'custom_fields': {'source': 'interview'}}, {'type': 'ip', 'value': '2001:DB8::1'}, 'nope']})
    result = importing(client, 'json', content, dry_run=False)
    assets = by_key(client)

    assert result['valid'] == 2 and result['error_count'] == 1 and set(assets) == {'technology django', 'ip 2001:db8::1'}
    assert assets['technology django']['custom_fields'] == {'source': 'interview'}

    for format, text in (('json', '{not json'), ('json', '{"x": 1}'), ('csv', 'name,url\na,b\n'), ('openapi', 'just: text'), ('openapi', '- a\n- b\n')):
        error = importing(client, format, text, expect=422)

        assert error['error']['code'] == 'invalid_value', (format, text)

    rows = 'type,value\n' + ''.join(f'domain,d{index}.test\n' for index in range(MAX_IMPORT_ROWS + 1))

    assert 'At most' in importing(client, 'csv', rows, expect=422)['error']['message']


def test_openapi_yaml_becomes_an_api_with_endpoints(client: TestClient) -> None:
    """
    Every operation becomes an endpoint under the server URL with
    `{param}` written `{id}`, described by the API asset; parameter
    names are kept; a description without a server needs `base_url`.
    """
    result = importing(client, 'openapi', OPENAPI_YAML, dry_run=False)
    assets = by_key(client)
    user = assets['endpoint GET https://api.shop.test:443/v2/users/{id}']

    assert result['api'] == {'value': 'openapi https://api.shop.test/v2 (Shop API)', 'version': '2.1.0', 'endpoints': 3}
    assert 'endpoint DELETE https://api.shop.test:443/v2/users/{id}' in assets and 'endpoint POST https://api.shop.test:443/v2/orders' in assets
    assert user['attributes']['parameters'] == ['userId', 'fields'] and user['attributes']['operation_id'] == 'getUser'
    assert assets['api openapi:https://api.shop.test:443/v2']['attributes']['version'] == '2.1.0'

    swagger = json.dumps({'swagger': '2.0', 'host': 'legacy.shop.test', 'basePath': '/api', 'schemes': ['http'], 'paths': {'/ping': {'get': {}}}})
    relative = json.dumps({'openapi': '3.1.0', 'servers': [{'url': '/v1'}], 'paths': {'/a': {'get': {}}}})

    assert importing(client, 'openapi', swagger)['preview'][0]['value'] == 'openapi http://legacy.shop.test/api'
    assert 'base_url' in importing(client, 'openapi', relative, expect=422)['error']['message']
    assert importing(client, 'openapi', relative, base_url='https://x.shop.test')['assets'] >= 4


def test_yaml_aliases_are_refused(client: TestClient) -> None:
    """
    A YAML document with anchors and aliases is refused, so a small file
    cannot expand into a large one.
    """
    bomb = 'openapi: 3.0.0\na: &a ["x","x"]\nb: &b [*a,*a]\nc: [*b,*b]\npaths: {}\n'

    assert 'aliases' in importing(client, 'openapi', bomb, expect=422)['error']['message']
