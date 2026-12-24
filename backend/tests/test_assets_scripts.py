"""
Analyze scripts: endpoints named in captured JavaScript become
discovered assets of their origin; static files and code fragments are
not endpoints; other sites' URLs are labelled out of scope; nothing is
sent.
"""

import gzip

from fastapi.testclient import TestClient

from app.core.assets.scripts import ScriptEndpoint, script_endpoints
from tests.annotations_support import seed_flows


SCRIPT = """
const api = "/api/v1/users";
fetch(`/api/v1/orders/${id}/items`);
axios.post('/graphql', body);
const logo = "/static/logo.png", css = '/assets/app.css';
const route = '/account/:id/settings';
load("https://cdn.other.net/v2/track");
const noise = "/", divide = 'a/b', regex = "/^[a-z]+$/";
"""


def test_extraction_keeps_endpoints_and_drops_noise() -> None:
    found = script_endpoints(SCRIPT)

    assert ScriptEndpoint(None, None, None, '/api/v1/users') in found
    assert ScriptEndpoint(None, None, None, '/api/v1/orders/{id}/items') in found
    assert ScriptEndpoint(None, None, None, '/graphql') in found
    assert ScriptEndpoint(None, None, None, '/account/{id}/settings') in found
    assert ScriptEndpoint('https', 'cdn.other.net', None, '/v2/track') in found
    assert not any(item.path.endswith(('.png', '.css')) for item in found)
    assert not any(item.path in ('/', '/^[a-z]+$/') for item in found)


def test_analysis_adds_endpoints_from_history(client: TestClient) -> None:
    vault = client.post('/api/v1/vaults', json={'name': 'Scripts', 'target_domain': 'app.test', 'scope_enabled': True}).json()
    seed_flows(client, vault['id'], [
        {'path': '/static/main.js', 'mime_type': 'application/javascript', 'response_headers': [['Content-Encoding', 'gzip']], 'response_body': gzip.compress(SCRIPT.encode())},
        {'path': '/index.html', 'mime_type': 'text/html', 'response_body': b'<script>fetch("/api/hidden")</script>'},
    ])

    result = client.post(f'/api/v1/vaults/{vault["id"]}/assets/scripts')

    assert result.status_code == 200, result.text
    assert result.json()['scripts'] == 1
    assert result.json()['endpoints'] >= 5
    assert result.json()['created'] >= 5

    items = client.get(f'/api/v1/vaults/{vault["id"]}/assets', params={'type': 'endpoint', 'limit': 100}).json()['items']
    values = {item['value']: item for item in items}

    assert any('/api/v1/users' in value for value in values)
    assert not any('/api/hidden' in value for value in values)

    other = next(item for value, item in values.items() if 'cdn.other.net' in value)

    assert other['scope'] == 'out'
    assert other['review'] == 'discovered'

    again = client.post(f'/api/v1/vaults/{vault["id"]}/assets/scripts').json()

    assert again['created'] == 0
