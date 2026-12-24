"""
The randomness analysis through REST and MCP: tokens given directly, or
read from history (a cookie, a header, a body pattern) with only
statistics coming back, and the evidence grant required to read history.
"""

import secrets

from fastapi.testclient import TestClient

from tests.agent_support import issue_token
from tests.annotations_support import seed_flows
from tests.test_agent_permissions import call, denied
from tests.test_mcp import tool


def url() -> str:
    return '/api/v1/sequencer/analyze'


def test_samples_given_directly(client: TestClient, workspace: dict) -> None:
    report = client.post(url(), json={'samples': [secrets.token_hex(16) for _ in range(500)]}).json()

    assert report['samples'] == 500 and report['verdict'] in ('strong', 'reasonable') and report['flows_read'] is None
    assert client.post(url(), json={}).status_code == 422
    assert client.post(url(), json={'source': {'kind': 'cookie'}}).status_code == 422


def test_tokens_read_from_history_never_come_back(client: TestClient, workspace: dict) -> None:
    tokens = [secrets.token_hex(16) for _ in range(300)]
    seed_flows(client, [
        {
            'path':             '/login',
            'response_headers': [['Set-Cookie', f'sid={token}; Path=/; HttpOnly'], ['X-Request-Token', token]],
            'response_body':    f'<input name="csrf" value="{token}">'.encode(),
        }
        for token in tokens
    ])

    by_cookie = client.post(url(), json={'source': {'kind': 'cookie', 'name': 'sid', 'search': 'login'}})
    by_header = client.post(url(), json={'source': {'kind': 'header', 'name': 'x-request-token'}}).json()
    by_body = tool(client, 'sequencer_analyze', kind='body', pattern='name="csrf" value="([0-9a-f]+)"')

    assert by_cookie.status_code == 200 and by_cookie.json()['samples'] == 300 and by_cookie.json()['flows_read'] == 300
    assert by_header['samples'] == 300 and by_body['samples'] == 300
    assert not any(token in by_cookie.text for token in tokens[:20])
    assert client.post(url(), json={'source': {'kind': 'body', 'pattern': '('}}).status_code == 422


def test_reading_history_needs_the_evidence_grant(client: TestClient, workspace: dict) -> None:
    blind, _token = issue_token(client, grants={'reports': ['read']})

    assert denied(call(client, blind, 'sequencer_analyze', kind='cookie', name='sid'))['resource'] == 'http_evidence'
