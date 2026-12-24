"""
HAR export review: before an export, the credentials the selected
requests carry are found in their URL, headers and bodies, counted by
kind and part, with the requests holding them; filters and selections
apply as for the export, and nothing is exported.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, workspace_url


def test_review_finds_credentials_in_requests(client: TestClient, workspace: dict) -> None:
    leaky, clean = seed_flows(client, [
        {'path': '/me', 'request_headers': [['Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl']], 'response_body': b'{"ok": true}'},
        {'path': '/health', 'request_headers': [['Accept', '*/*']]},
    ])

    review = client.get(f'{workspace_url()}/flows/export.har/review').json()

    assert (review['findings'], review['checked'], review['with_secrets']) == (2, 2, 1)
    assert review['items'][0]['id'] == leaky and review['items'][0]['fields'] == ['request headers']
    assert client.get(f'{workspace_url()}/flows/export.har/review', params={'ids': [clean]}).json()['with_secrets'] == 0
