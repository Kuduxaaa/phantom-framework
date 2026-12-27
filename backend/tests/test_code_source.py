"""
Code sources: a saved Git repository checked like an uploaded zip
(`test_source_check.py`). The actual clone is mocked here
(`test_git_source.py` proves the clone and archive mechanics for real);
these tests are about the source's own lifecycle, its credential, and
that checking it reaches `/findings/source`'s own pipeline unchanged.
"""

import io
import zipfile

import pytest

from fastapi.testclient import TestClient

from app.services import code_source as code_source_module
from tests.agent_support import issue_token
from tests.annotations_support import target


KEY = 'AKIA' + 'Q7RT2MZX9WLB4KPD'


def archive(files: dict) -> bytes:
    data = io.BytesIO()

    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as made:
        for name, text in files.items():
            made.writestr(name, text)

    return data.getvalue()


@pytest.fixture
def fetched(monkeypatch: pytest.MonkeyPatch):
    """
    Replaces the real clone with one that hands back a fixed project and
    records the url, ref and credential it was called with.
    """

    calls = []

    async def fake(url, ref, auth=None):
        calls.append({'url': url, 'ref': ref, 'auth': auth})

        return archive({'app.py': f"KEY = '{KEY}'\n"})

    monkeypatch.setattr(code_source_module, 'fetch_archive', fake)

    return calls


def test_a_source_is_added_listed_and_removed(client: TestClient, workspace: dict) -> None:
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git'}).json()

    assert created['has_auth'] is False
    assert created['url'] == 'https://github.com/example/phantom.git'

    listed = client.get('/api/v1/code-sources').json()
    assert [row['name'] for row in listed] == ['phantom']

    assert client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://example.com/x.git'}).status_code == 409

    assert client.delete(f'/api/v1/code-sources/{created["id"]}').status_code == 204
    assert client.get('/api/v1/code-sources').json() == []
    assert client.delete(f'/api/v1/code-sources/{created["id"]}').status_code == 404


def test_only_https_can_be_saved(client: TestClient, workspace: dict) -> None:
    for bad in ('file:///etc/passwd', 'ext::sh -c id', 'ssh://git@example.com/x', 'http://example.com/x.git'):
        assert client.post('/api/v1/code-sources', json={'name': 'bad', 'url': bad}).status_code == 422

    assert client.get('/api/v1/code-sources').json() == []


def test_a_credential_is_never_read_back(client: TestClient, workspace: dict) -> None:
    created = client.post('/api/v1/code-sources', json={'name': 'private', 'url': 'https://example.com/x.git', 'username': 'bot', 'token': 'ghp_secret_token_value'}).json()

    assert created['has_auth'] is True
    assert 'token' not in created and 'username' not in created
    assert 'ghp_secret_token_value' not in str(client.get('/api/v1/code-sources').json())


def test_checking_reaches_the_project_pipeline_with_the_right_ref_and_credential(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git', 'username': 'bot', 'token': 'ghp_abc'}).json()

    preview = client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'v2.0.0', 'target_id': host, 'dry_run': True}).json()

    assert (preview['valid'], preview['created'], preview['dry_run']) == (1, 0, True)
    assert fetched == [{'url': 'https://github.com/example/phantom.git', 'ref': 'v2.0.0', 'auth': ('bot', 'ghp_abc')}]
    assert client.get('/api/v1/findings').json() == []

    confirmed = client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'v2.0.0', 'target_id': host, 'dry_run': False}).json()
    assert confirmed['created'] == 1
    assert client.get('/api/v1/findings').json()[0]['affected_url'] == 'app.py'


def test_checking_a_public_source_passes_no_credential(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'oss', 'url': 'https://github.com/example/oss.git'}).json()

    client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host})

    assert fetched[0]['auth'] is None


def test_an_agent_cannot_add_list_check_or_remove_a_source(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git'}).json()

    token, _ = issue_token(client, preset='full_access')
    headers = {'Authorization': f'Bearer {token}'}

    assert client.post('/api/v1/code-sources', json={'name': 'x', 'url': 'https://example.com/x.git'}, headers=headers).status_code in (401, 403)
    assert client.get('/api/v1/code-sources', headers=headers).status_code in (401, 403)
    assert client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host}, headers=headers).status_code in (401, 403)
    assert client.delete(f'/api/v1/code-sources/{created["id"]}', headers=headers).status_code in (401, 403)
