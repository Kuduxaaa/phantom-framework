"""
Typed research resources for agents: the scope snapshot (entries and
engagement rules), the recent asset inventory (values masked) and the
report drafts, each readable through resources/read.
"""

import json

from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url
from tests.reports_support import create_report
from tests.test_mcp import rpc


def read(client: TestClient, uri: str) -> dict:
    result = rpc(client, 'resources/read', {'uri': uri}).json()

    assert 'result' in result, result

    return json.loads(result['result']['contents'][0]['text'])


def test_scope_assets_and_reports_are_resources(client: TestClient, workspace: dict) -> None:
    client.post(f'{workspace_url()}/assets', json={'type': 'subdomain', 'value': 'api.127.0.0.1.nip.io'})
    create_report(client, title='Draft')

    scope = read(client, 'phantom://scope')
    assets = read(client, 'phantom://assets')
    reports = read(client, 'phantom://reports')

    assert [entry['value'] for entry in scope['entries']] == ['127.0.0.1'] and 'active_testing' in scope['engagement']
    assert assets['total'] >= 1 and 'redacted' in assets
    assert [item['title'] for item in reports['items']] == ['Draft']

    listed = {item['uri'] for item in rpc(client, 'resources/list').json()['result']['resources']}

    assert {'phantom://scope', 'phantom://assets', 'phantom://reports'} <= listed
