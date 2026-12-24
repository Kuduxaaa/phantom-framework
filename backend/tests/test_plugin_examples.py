"""
Compatibility tests: every example plugin in `plugins/examples` installs
from its folder and works through the real host, end to end.
"""

import base64

import pytest

from fastapi.testclient import TestClient

from app.core.plugins.package import read_package
from tests.annotations_support import workspace_url
from tests.har_support import detail, entry, har, history, imported, set_export
from tests.notes_support import JWT
from tests.plugins_support import EXAMPLES, example, folder_package
from tests.reports_support import complete_pentest, engagement, report_url


@pytest.mark.parametrize('name', sorted(path.name for path in EXAMPLES.iterdir() if path.is_dir()))
def test_every_example_is_a_valid_sdk_package(name: str) -> None:
    """
    Each example's folder zips into a package the installer accepts, and
    its entry module defines every handler it declares.
    """

    package = read_package(folder_package(EXAMPLES / name))
    source = package.files[package.manifest.entry].decode('utf-8')
    contributes = package.manifest.contributes

    for item in contributes.report_formats + contributes.importers + contributes.renderers:
        assert f'def {item.handler}(' in source


def test_findings_csv_exports_the_findings_of_a_report(client: TestClient, workspace: dict) -> None:
    """
    One row per included finding, in report order, with a header row.
    """

    example(client, 'findings-csv')
    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)

    response = client.get(f'{report_url(report["id"])}/export', params={'plugin': 'findings-csv', 'plugin_format': 'csv'})
    lines = response.text.splitlines()

    assert response.status_code == 200, response.text
    assert lines[0] == 'id,title,severity,status,cvss_score,cwe_id,cve_id,target,affected_url,affected_parameter'
    assert len(lines) == 2 and 'Stored XSS in comments,high,validated,8.1,CWE-79' in lines[1]
    assert 'Verbose server banner' not in response.text


def test_findings_csv_cells_cannot_run_as_formulas() -> None:
    """
    The plugin's own cell function, run directly.
    """

    import importlib.util

    spec = importlib.util.spec_from_file_location('findings_csv', EXAMPLES / 'findings-csv' / 'plugin.py')
    module = importlib.util.module_from_spec(spec)

    import sys

    sys.path.insert(0, str(EXAMPLES.parents[1] / 'backend' / 'app' / 'core' / 'plugins' / 'sdk'))
    writes, sys.dont_write_bytecode = sys.dont_write_bytecode, True

    try:
        spec.loader.exec_module(module)

    finally:
        sys.path.pop(0)
        sys.dont_write_bytecode = writes

    assert module.cell('=1+1') == "'=1+1" and module.cell('@SUM(A1)') == "'@SUM(A1)" and module.cell('plain') == 'plain'
    assert module.cell(None) == ''


BURP = '''<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
]>
<items burpVersion="2024.1">
  <item>
    <time>Mon Jan 08 10:00:00 UTC 2024</time>
    <url><![CDATA[https://shop.test/api/cart?id=7]]></url>
    <host ip="10.0.0.1">shop.test</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[POST]]></method>
    <path><![CDATA[/api/cart?id=7]]></path>
    <request base64="true"><![CDATA[{request}]]></request>
    <status>201</status>
    <mimetype>JSON</mimetype>
    <response base64="true"><![CDATA[{response}]]></response>
  </item>
  <item>
    <time>Mon Jan 08 10:00:05 UTC 2024</time>
    <url><![CDATA[https://shop.test/logo.png]]></url>
    <method><![CDATA[GET]]></method>
    <request base64="true"><![CDATA[{image_request}]]></request>
    <status>200</status>
    <response base64="true"><![CDATA[{image}]]></response>
  </item>
</items>
'''


def encoded(text: bytes) -> str:
    return base64.b64encode(text).decode('ascii')


def test_burp_xml_import_brings_items_into_history(client: TestClient, workspace: dict) -> None:
    """
    Text and binary items become flows with their method, URL, status,
    headers, bodies and time, marked as imported.
    """

    example(client, 'burp-xml-import')

    document = BURP.format(
        request       = encoded(b'POST /api/cart?id=7 HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/json\r\n\r\n{"qty":2}'),
        response      = encoded(b'HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{"ok":true}'),
        image_request = encoded(b'GET /logo.png HTTP/2\r\nHost: shop.test\r\n\r\n'),
        image         = encoded(b'HTTP/2 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\xff'),
    ).encode('utf-8')

    response = client.post(f'{workspace_url()}/flows/import', params={'plugin': 'burp-xml-import', 'importer': 'items'}, files={'file': ('items.xml', document, 'application/xml')})

    assert response.status_code == 200, response.text
    assert response.json()['imported'] == 2 and response.json()['skipped'] == 0

    flows = {item['url']: item for item in (detail(client, flow['id']) for flow in history(client))}
    cart = flows['https://shop.test/api/cart?id=7']

    assert cart['method'] == 'POST' and cart['status_code'] == 201 and cart['source'] == 'import'
    assert cart['request_body']['content'] == '{"qty":2}' and cart['response_body']['content'] == '{"ok":true}'
    assert cart['created_at'].startswith('2024-01-08T10:00:00')

    logo = client.get(f'{workspace_url()}/flows/{flows["https://shop.test/logo.png"]["id"]}/body/response').content

    assert logo == b'\x89PNG\r\n\x1a\n\x00\xff'


def test_burp_xml_import_refuses_other_files(client: TestClient, workspace: dict) -> None:
    """
    A file that is not a Burp export fails in the plugin, not in Phantom.
    """

    example(client, 'burp-xml-import')

    response = client.post(f'{workspace_url()}/flows/import', params={'plugin': 'burp-xml-import', 'importer': 'items'}, files={'file': ('other.xml', b'<root/>', 'application/xml')})

    assert response.status_code == 502 and 'not a Burp Suite items export' in response.json()['error']['message']
    assert history(client) == []


def test_jwt_view_decodes_tokens_only_when_revealed(client: TestClient, workspace: dict) -> None:
    """
    Under the default export policy the body reaches the plugin masked;
    with reveal it decodes the token; other media types are refused.
    """

    example(client, 'jwt-view')

    body = '{"access_token": "%s"}' % JWT
    imported(client, har(entry(url='https://api.test/token', response={'headers': [{'name': 'Content-Type', 'value': 'application/json'}], 'content': {'size': len(body), 'mimeType': 'application/json', 'text': body}})))

    flow_id = history(client)[0]['id']
    url = f'{workspace_url()}/flows/{flow_id}/body/response/render'
    params = {'plugin': 'jwt-view', 'renderer': 'tokens'}

    masked = client.get(url, params=params).json()

    assert masked['masked'] is True and JWT not in masked['text'] and 'reveal them' in masked['text']

    set_export(client, 'reveal')
    shown = client.get(url, params=params).json()

    assert shown['masked'] is False
    assert '"alg": "HS256"' in shown['text'] and '"sub": "1234567890"' in shown['text']
    assert 'not verified' in shown['text'] and JWT not in shown['text']

    assert client.get(f'{workspace_url()}/flows/{flow_id}/body/request/render', params=params).status_code == 404
