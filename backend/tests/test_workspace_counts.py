"""
The workspace's module counters: open findings only, so a resolved
finding does not keep a badge lit, and dangerous affected-URL schemes
are refused.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, workspace_url


def stats(client: TestClient) -> dict:
    return client.get('/api/v1/workspace').json()['stats']


def test_the_finding_counter_counts_only_open_findings(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    high = finding(client, host['id'], title='Stored XSS')
    finding(client, host['id'], title='Verbose banner')

    assert stats(client)['findings'] == 2

    assert client.patch(f'{workspace_url()}/findings/{high["id"]}', json={'status': 'resolved'}).status_code == 200

    after = stats(client)

    assert after['findings'] == 1
    assert sum(after['by_severity'].values()) == 1


def test_a_dangerous_affected_url_is_refused(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')

    for bad in ('javascript:alert(1)', 'JavaScript:alert(1)', ' data:text/html,<script>', 'not a url'):
        response = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'XSS', 'affected_url': bad})

        assert response.status_code == 422, response.text

    ok = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'XSS', 'affected_url': 'https://127.0.0.1/q?x=1'})

    assert ok.status_code == 201
