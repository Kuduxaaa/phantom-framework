"""
Contract tests for the REST calls the interface makes.

Every function in `frontend/src/api/resources.ts` that no other test
exercises is called here, and each response is checked to carry at least
the fields of its TypeScript type in `frontend/src/api/types.ts`.
"""

import time

from typing import Iterable

import httpx

from fastapi.testclient import TestClient

from app.config import Settings
from tests.test_api import VALID_TEMPLATE


VAULT = {'id', 'name', 'platform', 'target_domain', 'program_url', 'scope_rules', 'created_at', 'updated_at', 'stats'}

VAULT_STATS = {'targets', 'findings', 'by_severity', 'active_scans', 'last_activity'}

TARGET = {
    'id', 'vault_id', 'identifier', 'target_type', 'status', 'is_wildcard', 'ip_address', 'tech_stack',
    'risk_score', 'description', 'last_scanned_at', 'created_at', 'findings_count',
}

FINDING = {
    'id', 'target_id', 'target_identifier', 'scan_id', 'signature_id', 'title', 'severity', 'status',
    'description', 'affected_url', 'affected_parameter', 'poc', 'remediation', 'evidence', 'cvss_score',
    'cwe_id', 'cve_id', 'bounty_amount', 'reported_at', 'created_at', 'updated_at',
}

SCAN = {
    'id', 'target_id', 'target_identifier', 'scan_type', 'status', 'config', 'result_summary',
    'error_message', 'findings_count', 'started_at', 'completed_at', 'duration_seconds', 'created_at',
}

ENGINE = {'name', 'title', 'description', 'consumes', 'produces'}

SIGNATURE = {
    'id', 'signature_id', 'name', 'severity', 'category', 'tags', 'version', 'author', 'description',
    'is_active', 'source', 'execution_count', 'success_count', 'updated_at',
}

FLOW = {
    'id', 'vault_id', 'source', 'method', 'scheme', 'host', 'port', 'path', 'query', 'status_code',
    'response_size', 'mime_type', 'duration_ms', 'in_scope', 'error', 'created_at',
}

PROXY_STATUS = {'running', 'host', 'port', 'bind_host', 'bind_port', 'intercepting', 'held', 'vault_id', 'ca_cert_url', 'error'}


def has_fields(payload: dict, fields: Iterable[str]) -> bool:
    """
    Whether a response object carries every field of a TypeScript type.

    Args:
        payload: Decoded JSON object.
        fields: Field names of the type.

    Returns:
        True when no field is missing.
    """

    return set(fields) <= set(payload)


def test_system_info_and_vault_crud(client: TestClient) -> None:
    """
    systemApi.info and vaultsApi.list/get/update/remove.
    """

    info = client.get('/api/v1/system/info').json()

    assert info['name'] == 'Phantom'
    assert {'crawler', 'signature'} <= set(info['engines'])
    assert has_fields(info['proxy'], PROXY_STATUS)

    created = client.post('/api/v1/vaults', json={
        'name':          'Program',
        'platform':      'hackerone',
        'target_domain': 'example.com',
        'program_url':   None,
        'scope_rules':   {'in': ['example.com'], 'out': ['admin.example.com']},
    }).json()

    listed = client.get('/api/v1/vaults').json()

    assert [vault['id'] for vault in listed] == [created['id']]
    assert has_fields(listed[0], VAULT)
    assert has_fields(listed[0]['stats'], VAULT_STATS)
    assert client.get(f'/api/v1/vaults/{created["id"]}').json() == listed[0]

    updated = client.patch(f'/api/v1/vaults/{created["id"]}', json={
        'name':        'Renamed',
        'program_url': 'https://hackerone.com/example',
        'scope_rules': {'in': ['*.example.com'], 'out': []},
    }).json()

    assert updated['name'] == 'Renamed'
    assert updated['program_url'] == 'https://hackerone.com/example'
    assert updated['scope_rules'] == {'in': ['*.example.com'], 'out': [], 'in_urls': [], 'out_urls': []}

    cleared = client.patch(f'/api/v1/vaults/{created["id"]}', json={'program_url': None}).json()

    assert cleared['program_url'] is None
    assert client.delete(f'/api/v1/vaults/{created["id"]}').status_code == 204
    assert client.get(f'/api/v1/vaults/{created["id"]}').status_code == 404
    assert client.get('/api/v1/vaults').json() == []


def test_target_list_patch_and_remove(client: TestClient, vault: dict) -> None:
    """
    targetsApi.list/update/remove, including the list filters.
    """

    base = f'/api/v1/vaults/{vault["id"]}/targets'
    target = client.post(base, json={'identifier': '127.0.0.1', 'target_type': 'api', 'description': 'lab'}).json()

    listed = client.get(base).json()

    assert has_fields(listed[0], TARGET)
    assert listed[0]['target_type'] == 'api'

    patched = client.patch(f'{base}/{target["id"]}', json={'status': 'archived', 'description': None}).json()

    assert patched['status'] == 'archived'
    assert client.get(base, params={'status': 'archived'}).json()[0]['id'] == target['id']
    assert client.get(base, params={'status': 'active'}).json() == []
    assert client.get(base, params={'search': '127'}).json()[0]['id'] == target['id']
    assert client.delete(f'{base}/{target["id"]}').status_code == 204
    assert client.get(base).json() == []


def test_finding_get_filters_and_remove(client: TestClient, vault: dict) -> None:
    """
    findingsApi.list with status and target filters, get and remove.
    """

    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()
    base = f'/api/v1/vaults/{vault["id"]}/findings'

    finding = client.post(base, json={
        'target_id':    target['id'],
        'title':        'Open redirect',
        'severity':     'medium',
        'description':  'desc',
        'affected_url': 'http://127.0.0.1/next',
        'poc':          'GET /next?u=//evil',
        'remediation':  'validate',
    }).json()

    assert has_fields(finding, FINDING)
    assert client.get(f'{base}/{finding["id"]}').json() == finding

    patched = client.patch(f'{base}/{finding["id"]}', json={'status': 'triaging', 'bounty_amount': 100}).json()

    assert patched['bounty_amount'] == 100
    assert client.get(base, params=[('status', 'triaging'), ('status', 'new')]).json()[0]['id'] == finding['id']
    assert client.get(base, params={'status': 'resolved'}).json() == []
    assert client.get(base, params={'target_id': target['id'], 'search': 'redirect'}).json()[0]['id'] == finding['id']
    assert client.get(base, params=[('severity', 'medium'), ('severity', 'high')]).json()[0]['id'] == finding['id']
    assert client.delete(f'{base}/{finding["id"]}').status_code == 204
    assert client.get(f'{base}/{finding["id"]}').status_code == 404


def test_engines_scan_list_and_remove(client: TestClient, vault: dict, lab_server: str) -> None:
    """
    scansApi.engines/list/get/remove.
    """

    engines = client.get('/api/v1/engines').json()

    assert all(has_fields(engine, ENGINE) for engine in engines)

    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()
    base = f'/api/v1/vaults/{vault["id"]}/scans'

    scan = client.post(base, json={
        'target_id': target['id'],
        'url':       f'{lab_server}/',
        'config':    {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}},
    }).json()

    assert has_fields(scan, SCAN)
    assert client.delete(f'{base}/{scan["id"]}').status_code in (204, 409)

    deadline = time.time() + 60
    detail = {}

    while time.time() < deadline:
        detail = client.get(f'{base}/{scan["id"]}').json()

        if detail['status'] in {'completed', 'failed', 'cancelled'}:
            break

        time.sleep(0.1)

    assert detail['status'] == 'completed'
    assert has_fields(detail, SCAN | {'log', 'progress'})
    assert client.get(base).json()[0]['id'] == scan['id']
    assert client.get(base, params={'target_id': target['id'], 'status': 'completed'}).json()[0]['id'] == scan['id']
    assert client.get(base, params={'status': 'running'}).json() == []
    assert client.delete(f'{base}/{scan["id"]}').status_code == 204
    assert client.get(base).json() == []


def test_signature_get_update_remove_and_filters(client: TestClient) -> None:
    """
    signaturesApi.get/update/remove and the list filters.
    """

    created = client.post('/api/v1/signatures', json={'template': VALID_TEMPLATE}).json()

    assert has_fields(created, SIGNATURE | {'template'})

    detail = client.get(f'/api/v1/signatures/{created["id"]}').json()

    assert detail['template'] == VALID_TEMPLATE.strip()
    assert detail['severity'] in {'critical', 'high', 'medium', 'low', 'info'}

    edited = client.patch(f'/api/v1/signatures/{created["id"]}', json={'template': VALID_TEMPLATE.replace('severity: low', 'severity: high')}).json()

    assert edited['severity'] == 'high'
    assert client.get('/api/v1/signatures', params={'search': 'lab-reflection', 'source': 'user'}).json()[0]['id'] == created['id']
    assert client.get('/api/v1/signatures', params={'active': 'false', 'source': 'user'}).json() == []
    assert all(item['category'] == 'injection' for item in client.get('/api/v1/signatures', params={'category': 'injection'}).json())
    assert client.delete(f'/api/v1/signatures/{created["id"]}').status_code == 204
    assert client.get(f'/api/v1/signatures/{created["id"]}').status_code == 404


def test_proxy_vault_hosts_clear_ca_and_history_filters(
    client:     TestClient,
    vault:      dict,
    lab_server: str,
    settings:   Settings,
) -> None:
    """
    proxyApi.setVault/hosts/clear/flows filters and cursor, the CA download
    and replay keeping body whitespace.
    """

    other = client.post('/api/v1/vaults', json={'name': 'Other', 'target_domain': 'example.org'}).json()

    assert client.post('/api/v1/proxy/start', json={'vault_id': other['id']}).json()['vault_id'] == other['id']

    switched = client.put('/api/v1/proxy/vault', json={'vault_id': vault['id']}).json()

    assert switched['vault_id'] == vault['id']
    assert has_fields(switched, PROXY_STATUS)

    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', trust_env=False) as browser:
        browser.get(f'{lab_server}/search?q=one')
        browser.get(f'{lab_server}/?q=two')

    base = f'/api/v1/vaults/{vault["id"]}/flows'
    flows = []

    for _ in range(100):
        flows = client.get(base).json()

        if len(flows) == 2:
            break

        time.sleep(0.05)

    assert len(flows) == 2
    assert all(has_fields(flow, FLOW) for flow in flows)
    assert client.get(f'/api/v1/vaults/{other["id"]}/flows').json() == []

    page = client.get(base, params={'limit': 1}).json()
    older = client.get(base, params={'limit': 1, 'before_id': page[0]['id']}).json()

    assert [flow['id'] for flow in page + older] == [flow['id'] for flow in flows]
    assert client.get(base, params={'search': 'search'}).json()[0]['path'] == '/search'
    assert len(client.get(base, params={'host': '127.0.0.1', 'method': 'GET', 'status_class': 2, 'in_scope': 'true'}).json()) == 2
    assert client.get(base, params={'in_scope': 'false'}).json() == []
    assert client.get(base, params={'status_class': 6}).status_code == 422
    assert client.get(f'{base}/hosts').json() == [{'host': '127.0.0.1', 'in_scope': True, 'count': 2}]

    ca = client.get('/api/v1/proxy/ca.pem')

    assert ca.status_code == 200
    assert ca.text.startswith('-----BEGIN CERTIFICATE-----')
    assert 'PRIVATE KEY' not in ca.text

    replayed = client.post(f'/api/v1/vaults/{vault["id"]}/replay', json={
        'method':  'POST',
        'url':     f'{lab_server}/',
        'headers': [['Content-Type', 'text/plain']],
        'body':    '  spaced body\n',
    }).json()

    assert replayed['request_body']['content'] == '  spaced body\n'

    assert client.delete(base).json() == {'deleted': 3, 'kept': 0}
    assert client.get(base).json() == []
    assert client.get(f'{base}/hosts').json() == []
    assert client.post('/api/v1/proxy/stop').json()['running'] is False
