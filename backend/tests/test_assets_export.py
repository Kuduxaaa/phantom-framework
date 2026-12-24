"""
Inventory exports: JSON and CSV of the filtered assets under the export
redaction policy, with formula-safe CSV cells.
"""

import csv
import io

from fastapi.testclient import TestClient

from tests.assets_support import assets_url, create, shop_flows, sync
from tests.har_support import set_export
from tests.websocket_support import TOKEN


def test_json_export_follows_the_filter_and_redacts(client: TestClient) -> None:
    """
    The filter selects what is exported; credentials are masked under
    the default policy and kept when the policy reveals them.
    """
    shop_flows(client)
    sync(client)
    create(client, type='domain', value='workspace.shop.test', custom_fields={'auth': f'Bearer {TOKEN}'})

    response = client.get(f'{assets_url()}/export', params={'type': 'subdomain'})
    document = response.json()

    assert response.status_code == 200 and response.headers['x-phantom-redacted'] == 'true'
    assert document['count'] == 2 == int(response.headers['x-phantom-entries']) and {item['type'] for item in document['assets']} == {'subdomain'}
    assert TOKEN not in response.text and 'attachment; filename="assets-' in response.headers['content-disposition']

    set_export(client, 'reveal')

    assert TOKEN in client.get(f'{assets_url()}/export', params={'search': 'workspace'}).text


def test_csv_export_is_formula_safe_and_ask_needs_a_choice(client: TestClient) -> None:
    """
    CSV has a header and one row per asset, a leading `=` is neutralised;
    an `ask` policy refuses until the request chooses.
    """
    create(client, type='technology', value='=HYPERLINK("x")')
    response = client.get(f'{assets_url()}/export', params={'format': 'csv'})
    rows = list(csv.reader(io.StringIO(response.text)))

    assert response.headers['content-type'].startswith('text/csv') and rows[0][:3] == ['id', 'type', 'value']
    assert rows[1][2].startswith("'=") and len(rows) == 2

    set_export(client, 'ask')

    assert client.get(f'{assets_url()}/export').status_code == 409
    assert client.get(f'{assets_url()}/export', params={'reveal': 'false'}).headers['x-phantom-redacted'] == 'true'


def test_cyclonedx_export_maps_technologies_hosts_and_endpoints(client: TestClient) -> None:
    """
    The CycloneDX export is a 1.6 BOM: technologies are components with
    their versions, hosts and endpoints are services, parameters are
    left out, and credentials stay masked.
    """
    shop_flows(client)
    sync(client)
    create(client, type='technology', value='Django')
    create(client, type='domain', value='workspace.shop.test', custom_fields={'auth': f'Bearer {TOKEN}'})

    response = client.get(f'{assets_url()}/export', params={'format': 'cyclonedx'})
    document = response.json()
    names = {item['name'] for item in document['services']}
    types = {prop['value'] for item in document['services'] for prop in item['properties'] if prop['name'] == 'phantom:type'}

    assert response.status_code == 200 and response.headers['content-type'].startswith('application/vnd.cyclonedx+json')
    assert document['bomFormat'] == 'CycloneDX' and document['specVersion'] == '1.6' and document['serialNumber'].startswith('urn:uuid:')
    assert any(item['name'] == 'Django' and item['type'] == 'framework' for item in document['components'])
    assert 'workspace.shop.test' in names and 'parameter' not in types and 'subdomain' in types
    assert all(item['bom-ref'].startswith('asset-') for item in document['services'] + document['components'])
    assert any(item.get('endpoints') for item in document['services'] if 'endpoint' in {prop['value'] for prop in item['properties']})
    assert TOKEN not in response.text and int(response.headers['x-phantom-entries']) == len(document['components']) + len(document['services'])
