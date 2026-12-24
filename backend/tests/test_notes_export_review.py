"""
Note export review: before a note export, the credentials the chosen
notes (ids, a folder or the workspace) carry are counted with the notes
holding them; nothing is exported.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url


TOKEN = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl'


def test_review_counts_credentials_in_notes(client: TestClient, workspace: dict) -> None:
    base = f'{workspace_url()}/notes'

    leaky = client.post(base, json={'title': 'Login flow', 'body': f'Replay with\n\n{TOKEN}\n'}).json()
    clean = client.post(base, json={'title': 'Plan', 'body': 'Map the API first.'}).json()

    review = client.get(f'{base}/export/review').json()

    assert (review['findings'], review['with_secrets']) == (2, 1)
    assert review['items'][0]['id'] == leaky['id'] and review['items'][0]['fields'] == ['text']
    assert client.get(f'{base}/export/review', params={'ids': [clean['id']]}).json()['with_secrets'] == 0
