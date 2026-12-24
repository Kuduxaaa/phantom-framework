"""
The finding lifecycle states: suspected and reopened are accepted,
listed and filtered like the others, through REST and MCP.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, workspace_url
from tests.test_mcp import tool


def test_suspected_and_reopened_are_states(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    lead = finding(client, host['id'], title='Maybe IDOR')
    back = finding(client, host['id'], title='Stored XSS')
    url = f'{workspace_url()}/findings'

    assert client.patch(f'{url}/{lead["id"]}', json={'status': 'suspected'}).json()['status'] == 'suspected'
    assert client.patch(f'{url}/{back["id"]}', json={'status': 'resolved'}).json()['status'] == 'resolved'
    assert tool(client, 'finding_update', finding_id=back['id'], status='reopened')['status'] == 'reopened'

    listed = client.get(url, params={'status': 'reopened'}).json()

    assert [row['id'] for row in listed] == [back['id']]
    assert client.patch(f'{url}/{lead["id"]}', json={'status': 'maybe'}).status_code == 422
