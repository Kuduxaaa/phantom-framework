"""
Export review: before a finding export, the credentials it would carry
are counted by kind and field and the findings holding them listed,
with the policy that decides what happens to them; reviewing exports
nothing and follows the same filters.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import target, workspace_url


TOKEN = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl'


def test_review_counts_credentials_before_export(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'

    leaky = client.post(base, json={'target_id': host['id'], 'title': 'Token in PoC', 'severity': 'high', 'poc': f'GET /me\n{TOKEN}', 'affected_url': 'http://127.0.0.1/cb?access_token=abcdef1234567890abcdef'}).json()
    client.post(base, json={'target_id': host['id'], 'title': 'Clean', 'severity': 'low', 'description': 'Nothing secret here'})

    review = client.get(f'{base}/export/review').json()

    assert (review['findings'], review['with_secrets'], review['policy']) == (2, 1, 'redact')
    assert review['items'][0]['id'] == leaky['id']
    assert {'poc', 'affected_url'} <= set(review['items'][0]['fields'])
    assert sum(review['by_kind'].values()) >= 2

    assert client.get(f'{base}/export/review', params={'severity': 'low'}).json()['with_secrets'] == 0
