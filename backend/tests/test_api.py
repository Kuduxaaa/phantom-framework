"""
API tests for vaults, targets, findings, signatures and security guards.
"""

from fastapi.testclient import TestClient


VALID_TEMPLATE = """
id: lab-reflection
name: Lab reflection
severity: low
requests:
  - method: GET
    path:
      - "/?q=phantom"
    matchers:
      - type: word
        words:
          - phantom
"""


def test_a_new_vault_starts_general_with_an_empty_scope(client: TestClient) -> None:
    """
    Nothing is in the scope until the user adds it; a vault created with
    its scope on and no rules covers its domain and subdomains.
    """

    empty = {'in': [], 'out': [], 'in_urls': [], 'out_urls': []}
    general = client.post('/api/v1/vaults', json={'name': 'Research'})
    named = client.post('/api/v1/vaults', json={'name': 'Program', 'target_domain': 'example.com'}).json()
    bounded = client.post('/api/v1/vaults', json={'name': 'Client', 'target_domain': 'example.com', 'scope_enabled': True}).json()

    assert general.status_code == 201
    assert (general.json()['target_domain'], general.json()['scope_rules'], general.json()['scope_enabled']) == ('', empty, False)
    assert named['scope_rules'] == empty and named['scope_enabled'] is False
    assert bounded['scope_rules'] == {**empty, 'in': ['example.com', '*.example.com']}


def test_target_scope_is_enforced(client: TestClient) -> None:
    """
    Targets outside the vault scope are rejected by the backend.
    """

    vault = client.post('/api/v1/vaults', json={'name': 'Program', 'target_domain': 'example.com', 'scope_enabled': True}).json()
    url = f'/api/v1/vaults/{vault["id"]}/targets'

    created = client.post(url, json={'identifier': 'https://API.example.com/login'})
    rejected = client.post(url, json={'identifier': 'evil.com'})
    duplicate = client.post(url, json={'identifier': 'api.example.com'})

    assert created.status_code == 201
    assert created.json()['identifier'] == 'api.example.com'
    assert rejected.status_code == 422
    assert rejected.json()['error']['code'] == 'out_of_scope'
    assert duplicate.status_code == 409


def test_finding_triage(client: TestClient, vault: dict) -> None:
    """
    Findings can be recorded manually and moved through triage.
    """

    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()
    base = f'/api/v1/vaults/{vault["id"]}/findings'

    finding = client.post(base, json={'target_id': target['id'], 'title': 'IDOR', 'severity': 'high'}).json()
    reported = client.patch(f'{base}/{finding["id"]}', json={'status': 'reported'}).json()

    assert finding['status'] == 'new'
    assert reported['status'] == 'reported'
    assert reported['reported_at'] is not None
    assert client.get(base, params={'severity': 'high'}).json()[0]['id'] == finding['id']
    assert client.get(base, params={'severity': 'low'}).json() == []


def test_vault_isolation(client: TestClient, vault: dict) -> None:
    """
    Resources of one vault are not reachable through another vault.
    """

    other = client.post('/api/v1/vaults', json={'name': 'Other', 'target_domain': 'example.org'}).json()
    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()

    response = client.patch(f'/api/v1/vaults/{other["id"]}/targets/{target["id"]}', json={'status': 'archived'})

    assert response.status_code == 404


def test_builtin_signatures_are_synced_and_read_only(client: TestClient) -> None:
    """
    Bundled templates are available and cannot be edited or deleted.
    """

    builtin = client.get('/api/v1/signatures', params={'source': 'builtin'}).json()

    assert len(builtin) >= 20

    first = builtin[0]['id']

    assert client.patch(f'/api/v1/signatures/{first}', json={'template': VALID_TEMPLATE}).status_code == 409
    assert client.delete(f'/api/v1/signatures/{first}').status_code == 409
    assert client.patch(f'/api/v1/signatures/{first}', json={'is_active': False}).json()['is_active'] is False


def test_signature_validation_uses_backend_engine(client: TestClient) -> None:
    """
    Validation reports come from the engine's parser and validator.
    """

    valid = client.post('/api/v1/signatures/validate', json={'template': VALID_TEMPLATE}).json()
    broken = client.post('/api/v1/signatures/validate', json={'template': 'id: x\nseverity: extreme\n'}).json()
    not_yaml = client.post('/api/v1/signatures/validate', json={'template': ': : :'}).json()

    assert valid['valid'] is True
    assert broken['valid'] is False
    assert any('severity' in error.lower() for error in broken['errors'])
    assert not_yaml['valid'] is False

    created = client.post('/api/v1/signatures', json={'template': VALID_TEMPLATE})
    rejected = client.post('/api/v1/signatures', json={'template': 'id: x\nseverity: extreme\n'})

    assert created.status_code == 201
    assert created.json()['source'] == 'user'
    assert rejected.status_code == 422


def test_untrusted_host_header_is_rejected(client: TestClient) -> None:
    """
    Requests with an unexpected Host header are refused (DNS rebinding).
    """

    response = client.get('/api/v1/system/health', headers={'Host': 'attacker.example'})

    assert response.status_code == 400


def test_websocket_rejects_foreign_origin(client: TestClient) -> None:
    """
    Browsers from other origins cannot open the realtime channel.
    """

    from starlette.websockets import WebSocketDisconnect

    try:
        with client.websocket_connect('/api/v1/ws', headers={'Origin': 'https://attacker.example'}) as ws:
            ws.receive_json()

        rejected = False

    except WebSocketDisconnect:
        rejected = True

    assert rejected


def test_cross_site_state_change_is_rejected(client: TestClient) -> None:
    """
    Another website cannot change state through the user's browser (CSRF).
    """

    foreign = client.post('/api/v1/proxy/stop', headers={'Origin': 'https://attacker.example'})
    cross_site = client.post('/api/v1/proxy/stop', headers={'Sec-Fetch-Site': 'cross-site'})
    same_origin = client.post('/api/v1/proxy/stop', headers={'Origin': 'http://127.0.0.1:5173'})
    read_only = client.get('/api/v1/system/health', headers={'Origin': 'https://attacker.example'})

    assert foreign.status_code == 403
    assert foreign.json()['error']['code'] == 'forbidden_origin'
    assert cross_site.status_code == 403
    assert same_origin.status_code == 200
    assert read_only.status_code == 200
