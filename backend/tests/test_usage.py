"""
Usage: what the workspace holds and did; agents cannot read it.
"""

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token
from tests.reports_support import finding, target


def test_usage_counts_what_is_stored(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding(client, host['id'], title='One', severity='low')
    finding(client, host['id'], title='Two', severity='high')

    usage = client.get('/api/v1/system/usage', params={'days': 7}).json()

    assert usage['days'] == 7 and usage['findings'] == 2 and usage['flows'] == 0 and usage['scans'] == 0
    assert usage['model_tokens'] == 0 and usage['estimated_cost'] == 0 and usage['body_store_bytes'] >= 0
    assert client.get('/api/v1/system/usage', params={'days': 0}).status_code == 422


def test_agents_cannot_read_usage(client: TestClient) -> None:
    token, _ = issue_token(client, preset='full_access')

    assert client.get('/api/v1/system/usage', headers=bearer(token)).status_code == 403
