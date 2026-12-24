"""
Passive providers: crt.sh names below an in-scope domain become
discovered assets attributed to the provider; out-of-scope domains and
a spent quota are refused; keyed providers need a key that is stored
encrypted and never returned; agents are refused.
"""

import json

import httpx

from fastapi.testclient import TestClient

from app.core.assets.providers import PROVIDERS, crtsh_names
from tests.agent_support import issue_token
from tests.annotations_support import workspace_url


CRT = json.dumps([
    {'name_value': 'api.lab.test\n*.dev.lab.test', 'common_name': 'api.lab.test'},
    {'name_value': 'lab.test'},
    {'name_value': 'evil.example'},
])


def transport(seen: list) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)

        if request.url.host == 'crt.sh':
            return httpx.Response(200, content=CRT.encode())

        if request.headers.get('APIKEY') != 'st-key-1234':
            return httpx.Response(403)

        return httpx.Response(200, json={'subdomains': ['mail', 'vpn']})

    return httpx.MockTransport(answer)


def test_names_are_cleaned_and_bounded() -> None:
    assert crtsh_names('lab.test', CRT) == ['api.lab.test', 'dev.lab.test', 'lab.test']


def test_lookups_are_scoped_quoted_and_attributed(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': 'lab.test', 'scope_enabled': True, 'scope_rules': {'in': ['lab.test', '*.lab.test'], 'out': []}})
    seen: list = []
    client.app.state.container.provider_transport = transport(seen)
    base = f'{workspace_url()}/assets/providers/lookup'

    result = client.post(base, json={'provider': 'crtsh', 'domain': 'lab.test'})

    assert result.status_code == 200, result.text
    assert (result.json()['names'], result.json()['used_today']) == (3, 1)

    assets = client.get(f'{workspace_url()}/assets', params={'review': ['discovered'], 'search': 'api.lab.test'}).json()['items']

    assert assets and 'provider' in assets[0]['sources']
    assert client.post(base, json={'provider': 'crtsh', 'domain': 'other.test'}).status_code == 422

    assert client.post(base, json={'provider': 'securitytrails', 'domain': 'lab.test'}).status_code == 422

    saved = client.put('/api/v1/asset-providers/securitytrails/key', json={'key': 'st-key-1234'}).json()

    assert saved['configured'] is True and 'key' not in saved
    assert client.post(base, json={'provider': 'securitytrails', 'domain': 'lab.test'}).json()['names'] == 2
    assert seen[-1].headers['APIKEY'] == 'st-key-1234'

    original = PROVIDERS['crtsh']
    PROVIDERS['crtsh'] = original.__class__(**{**original.__dict__, 'daily_limit': 1})

    try:
        assert client.post(base, json={'provider': 'crtsh', 'domain': 'lab.test'}).status_code == 409
    finally:
        PROVIDERS['crtsh'] = original

    token, _ = issue_token(client, preset='full_access')

    assert client.get('/api/v1/asset-providers', headers={'Authorization': f'Bearer {token}'}).status_code in (401, 403)
