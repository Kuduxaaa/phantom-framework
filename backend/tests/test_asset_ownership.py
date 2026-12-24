"""
Asset ownership: unverified by default; the user records verified,
disputed or not owned with how and a note, the change is in the asset's
history, going back to unverified clears the method, and agents cannot
set it.
"""

from fastapi.testclient import TestClient

from tests.agent_support import issue_token
from tests.annotations_support import workspace_url


def test_ownership_is_recorded_by_the_user(client: TestClient, workspace: dict) -> None:
    base = f'{workspace_url()}/assets'
    asset = client.post(base, json={'type': 'subdomain', 'value': 'api.127.0.0.1.nip.test'}).json()

    assert (asset['ownership'], asset['ownership_method']) == ('unverified', None)

    verified = client.patch(f'{base}/{asset["id"]}', json={'ownership': 'verified', 'ownership_method': 'dns_txt', 'ownership_note': 'TXT phantom-verify=abc'}).json()

    assert 'ownership' in verified, verified
    assert (verified['ownership'], verified['ownership_method'], verified['ownership_note']) == ('verified', 'dns_txt', 'TXT phantom-verify=abc')
    assert verified['ownership_at'] is not None
    assert any((event.get('details') or {}).get('ownership') == 'verified' for event in verified['history'])

    reset = client.patch(f'{base}/{asset["id"]}', json={'ownership': 'unverified'}).json()

    assert (reset['ownership'], reset['ownership_method']) == ('unverified', None)
    assert client.patch(f'{base}/{asset["id"]}', json={'ownership': 'mine'}).status_code == 422

    token, _ = issue_token(client, preset='full_access')

    assert client.patch(f'{base}/{asset["id"]}', json={'ownership': 'verified'}, headers={'Authorization': f'Bearer {token}'}).status_code in (401, 403)
