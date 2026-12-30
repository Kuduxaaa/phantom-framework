"""
Code sources: a saved Git repository checked like an uploaded zip
(`test_source_check.py`). The actual clone is mocked here
(`test_git_source.py` proves the clone and archive mechanics for real);
these tests are about the source's own lifecycle, its credential, the
SSH host key pinned on its first check, and that checking it reaches
`/findings/source`'s own pipeline unchanged.
"""

import io
import zipfile

import pytest

from fastapi.testclient import TestClient

from app.services import code_source as code_source_module
from tests.agent_support import issue_token
from tests.annotations_support import target
from tests.test_mcp import tool


KEY = 'AKIA' + 'Q7RT2MZX9WLB4KPD'

HOST_KEY = 'example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'

COMMIT = 'a' * 40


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
    records the url, ref and credential it was called with. An SSH call
    pins `HOST_KEY` the first time (no `host_key` given yet).
    """

    calls = []

    async def fake(url, ref, auth=None, ssh_key=None, host_key=None):
        calls.append({'url': url, 'ref': ref, 'auth': auth, 'ssh_key': ssh_key, 'host_key': host_key})

        return archive({'app.py': f"KEY = '{KEY}'\n"}), (HOST_KEY if ssh_key is not None and host_key is None else None), COMMIT

    monkeypatch.setattr(code_source_module, 'fetch_archive', fake)

    return calls


def test_a_source_is_added_listed_and_removed(client: TestClient, workspace: dict) -> None:
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git'}).json()

    assert created['auth'] is None
    assert created['url'] == 'https://github.com/example/phantom.git'

    listed = client.get('/api/v1/code-sources').json()
    assert [row['name'] for row in listed] == ['phantom']

    assert client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://example.com/x.git'}).status_code == 409

    assert client.delete(f'/api/v1/code-sources/{created["id"]}').status_code == 204
    assert client.get('/api/v1/code-sources').json() == []
    assert client.delete(f'/api/v1/code-sources/{created["id"]}').status_code == 404


def test_only_https_and_ssh_can_be_saved(client: TestClient, workspace: dict) -> None:
    for bad in ('file:///etc/passwd', 'ext::sh -c id', 'http://example.com/x.git', '', '/etc/passwd'):
        assert client.post('/api/v1/code-sources', json={'name': 'bad', 'url': bad}).status_code == 422

    for good, name in (('ssh://git@example.com/x.git', 'a'), ('git@example.com:owner/x.git', 'b')):
        assert client.post('/api/v1/code-sources', json={'name': name, 'url': good}).status_code == 201

    assert client.post('/api/v1/code-sources', json={'name': 'bad', 'url': 'file:///etc/passwd'}).status_code == 422
    assert [row['name'] for row in client.get('/api/v1/code-sources').json()] == ['a', 'b']


def test_a_credential_is_never_read_back(client: TestClient, workspace: dict) -> None:
    created = client.post('/api/v1/code-sources', json={'name': 'private', 'url': 'https://example.com/x.git', 'username': 'bot', 'token': 'ghp_secret_token_value'}).json()

    assert created['auth'] == 'basic'
    assert 'token' not in created and 'username' not in created
    assert 'ghp_secret_token_value' not in str(client.get('/api/v1/code-sources').json())


def test_an_ssh_credential_is_never_read_back(client: TestClient, workspace: dict) -> None:
    created = client.post('/api/v1/code-sources', json={'name': 'private', 'url': 'git@example.com:owner/x.git', 'private_key': '-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----'}).json()

    assert created['auth'] == 'ssh'
    assert 'private_key' not in created
    assert 'secret' not in str(client.get('/api/v1/code-sources').json())


def test_a_basic_credential_is_ignored_on_an_ssh_url_and_vice_versa(client: TestClient, workspace: dict) -> None:
    https_with_key = client.post('/api/v1/code-sources', json={'name': 'a', 'url': 'https://example.com/x.git', 'private_key': 'whatever'}).json()
    ssh_with_basic = client.post('/api/v1/code-sources', json={'name': 'b', 'url': 'git@example.com:x.git', 'username': 'bot', 'token': 'ghp_abc'}).json()

    assert https_with_key['auth'] is None
    assert ssh_with_basic['auth'] is None


def test_checking_reaches_the_project_pipeline_with_the_right_ref_and_credential(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git', 'username': 'bot', 'token': 'ghp_abc'}).json()

    preview = client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'v2.0.0', 'target_id': host, 'dry_run': True}).json()

    assert (preview['valid'], preview['created'], preview['dry_run']) == (1, 0, True)
    assert fetched == [{'url': 'https://github.com/example/phantom.git', 'ref': 'v2.0.0', 'auth': ('bot', 'ghp_abc'), 'ssh_key': None, 'host_key': None}]
    assert client.get('/api/v1/findings').json() == []

    confirmed = client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'v2.0.0', 'target_id': host, 'dry_run': False}).json()
    assert confirmed['created'] == 1

    finding = client.get('/api/v1/findings').json()[0]
    assert finding['affected_url'] == 'app.py'
    assert finding['evidence']['code'] == {'place': 'app.py', 'file': 'app.py', 'line': 1, 'commit': COMMIT}
    assert f'at commit `{COMMIT}`' in finding['description']

    exported = client.get('/api/v1/findings/export', params={'format': 'json'}).text

    assert COMMIT in exported and KEY not in exported
    assert tool(client, 'finding_get', finding_id=finding['id'])['evidence']['code'] == finding['evidence']['code']


def test_checking_a_public_source_passes_no_credential(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'oss', 'url': 'https://github.com/example/oss.git'}).json()

    client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host})

    assert fetched[0]['auth'] is None


def test_checking_an_ssh_source_sends_its_key_and_pins_the_host_key_once(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'ssh-repo', 'url': 'git@example.com:owner/x.git', 'private_key': 'the-key'}).json()

    assert created['host_key_fingerprint'] is None

    client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host})
    assert fetched[0] == {'url': 'git@example.com:owner/x.git', 'ref': 'main', 'auth': None, 'ssh_key': 'the-key', 'host_key': None}

    pinned = client.get('/api/v1/code-sources').json()[0]
    assert pinned['host_key_fingerprint'] is not None

    client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host})
    assert fetched[1] == {'url': 'git@example.com:owner/x.git', 'ref': 'main', 'auth': None, 'ssh_key': 'the-key', 'host_key': HOST_KEY}


def test_an_agent_cannot_add_list_check_or_remove_a_source(client: TestClient, workspace: dict, fetched: list) -> None:
    host = target(client, '127.0.0.1')['id']
    created = client.post('/api/v1/code-sources', json={'name': 'phantom', 'url': 'https://github.com/example/phantom.git'}).json()

    token, _ = issue_token(client, preset='full_access')
    headers = {'Authorization': f'Bearer {token}'}

    assert client.post('/api/v1/code-sources', json={'name': 'x', 'url': 'https://example.com/x.git'}, headers=headers).status_code in (401, 403)
    assert client.get('/api/v1/code-sources', headers=headers).status_code in (401, 403)
    assert client.post(f'/api/v1/code-sources/{created["id"]}/check', json={'ref': 'main', 'target_id': host}, headers=headers).status_code in (401, 403)
    assert client.delete(f'/api/v1/code-sources/{created["id"]}', headers=headers).status_code in (401, 403)
