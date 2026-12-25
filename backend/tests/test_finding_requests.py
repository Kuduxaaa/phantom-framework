"""
Evidence requests of findings: a request of the workspace is linked once
(again updates the note), listed with its request line, unlinked without
touching the request, refused across workspace, linked by agents with
findings.update, and taken first as report evidence.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, target, workspace_url
from tests.test_mcp import tool, tool_error


def test_link_list_unlink(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'IDOR'}).json()
    first, second = seed_flows(client, [{'path': '/orders/1', 'query': 'v=1'}, {'path': '/orders/2', 'status_code': 403}])
    url = f'{workspace_url()}/findings/{finding["id"]}/requests'

    assert client.post(url, json={'flow_id': first, 'note': 'my order'}).status_code == 200
    client.post(url, json={'flow_id': first, 'note': 'my own order'})
    rows = tool(client, 'finding_request_link', finding_id=finding['id'], flow_id=second, note='other user, refused')['requests']

    assert [(row['flow_id'], row['note'], row['actor'], row['method'], row['status_code']) for row in rows] == [(first, 'my own order', 'user', 'GET', 200), (second, 'other user, refused', 'agent', 'GET', 403)]
    assert rows[0]['url'] == 'https://app.test/orders/1?v=1'

    assert client.delete(f'{url}/{first}').json()[0]['flow_id'] == second
    assert client.delete(f'{url}/{first}').status_code == 404
    assert client.get(f'{workspace_url()}/flows/{first}').status_code == 200

    assert client.post(url, json={'flow_id': 999_999}).status_code == 404


def test_an_agent_records_a_finding_with_its_requests(client: TestClient, workspace: dict) -> None:
    """
    The requests are linked once each; an unknown one records nothing.
    """

    host = target(client, '127.0.0.1')
    first, second = seed_flows(client, [{'path': '/orders/1'}, {'path': '/orders/2'}])

    refused = tool_error(client, 'finding_create', target_id=host['id'], title='IDOR', flow_ids=[first, 999_999])
    before = client.get(f'{workspace_url()}/findings').json()
    created = tool(client, 'finding_create', target_id=host['id'], title='IDOR', flow_ids=[second, first, second])
    linked = client.get(f'{workspace_url()}/findings/{created["id"]}/requests').json()

    assert refused['code'] == 'not_found' and before == []
    assert created['linked_flow_ids'] == [second, first]
    assert [row['flow_id'] for row in linked] == [second, first]


def test_reports_take_linked_requests_as_evidence(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'IDOR', 'severity': 'high'}).json()
    [flow] = seed_flows(client, [{'path': '/orders/2'}])

    client.post(f'{workspace_url()}/findings/{finding["id"]}/requests', json={'flow_id': flow})

    report = client.post(f'{workspace_url()}/reports', json={'title': 'R', 'template': 'bug_bounty', 'finding_ids': [finding['id']]}).json()
    section = next(item for item in report['sections'] if item['kind'] == 'finding')

    assert section['evidence_flow_ids'] == [flow]
