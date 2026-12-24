"""
Note export tests: portable Markdown without private references, the
export redaction policy, and ZIP bundles of folders and chosen notes.
"""

import io
import zipfile

from fastapi.testclient import TestClient

from tests.annotations_support import finding, tag, target
from tests.notes_support import JWT, create, folder, notes_url
from tests.test_mcp_redaction import set_policy


def unzip(data: bytes) -> dict:
    """
    The files of a ZIP export by path.
    """

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name).decode('utf-8') for name in archive.namelist()}


def test_portable_export_turns_references_into_text(client: TestClient, workspace: dict) -> None:
    """
    A portable export keeps no `[[kind:id]]`, note id or alias syntax:
    references read as their alias or current label, gone objects as a
    marker; code stays exactly as written.
    """

    owner = target(client, '127.0.0.1')
    issue = finding(client, owner['id'], 'Stored XSS')
    auth = tag(client, 'auth')
    body = f'Found [[finding:{issue["id"]}]] on [[target:{owner["id"]}|the app]], see [[flow:4242]].\n\n`[[note:1]]`\n'
    note = create(client, title='Write-up: XSS', body=body, tag_ids=[auth['id']], template='finding')

    response = client.get(f'{notes_url()}/{note["id"]}/export')
    text = response.text

    assert response.status_code == 200 and response.headers['content-type'].startswith('text/markdown')
    assert 'filename="write-up-xss.md"' in response.headers['content-disposition']
    assert response.headers['x-phantom-entries'] == '1'
    assert 'Found Stored XSS on the app, see (removed flow).' in text and '`[[note:1]]`' in text
    assert f'[[finding:{issue["id"]}]]' not in text and 'phantom_note' not in text
    assert text.startswith('---\ntitle: "Write-up: XSS"\ntags: ["auth"]\ntemplate: finding\n')


def test_non_portable_export_keeps_references(client: TestClient, workspace: dict) -> None:
    """
    `portable=false` keeps the reference syntax and the note id, for
    re-import into a workstation.
    """

    note = create(client, title='Raw', body='see [[flow:12|login]]')

    text = client.get(f'{notes_url()}/{note["id"]}/export', params={'portable': False}).text

    assert 'see [[flow:12|login]]' in text and f'phantom_note: {note["id"]}' in text


def test_export_policy_applies(client: TestClient, workspace: dict) -> None:
    """
    Credentials are masked by default and `reveal=true` is refused; the
    reveal policy keeps them; ask needs a choice per export.
    """

    note = create(client, title='Token', body=f'Authorization: Bearer {JWT}')
    url = f'{notes_url()}/{note["id"]}/export'

    masked = client.get(url)

    assert JWT not in masked.text and '••••' in masked.text and masked.headers['x-phantom-redacted'] == 'true'
    assert client.get(url, params={'reveal': True}).status_code == 403

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': False}, export={'mode': 'reveal'})

    assert JWT in client.get(url).text and client.get(url).headers['x-phantom-redacted'] == 'false'

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': False}, export={'mode': 'ask'})

    asked = client.get(url)

    assert asked.status_code == 409 and asked.json()['error']['details']['confirm'] == 'reveal=true or reveal=false'
    assert JWT not in client.get(url, params={'reveal': False}).text
    assert JWT in str(unzip(client.get(f'{notes_url()}/export', params={'reveal': True, 'ids': [note['id']]}).content))


def test_folder_and_selection_bundles(client: TestClient, workspace: dict) -> None:
    """
    A folder exports with its subfolders as a ZIP laid out by folder,
    duplicate titles kept apart; chosen ids export just those notes;
    archived notes only on request; secrets masked inside the files.
    """

    recon = folder(client, 'Recon')
    api = folder(client, 'API', parent_id=recon['id'])
    first = create(client, title='Login', folder_id=recon['id'], body=f'token {JWT}')
    create(client, title='Login', folder_id=recon['id'])
    create(client, title='Endpoints', folder_id=api['id'])
    outside = create(client, title='Outside')
    old = create(client, title='Old', folder_id=api['id'])

    client.post(f'{notes_url()}/{old["id"]}/archive')

    response = client.get(f'{notes_url()}/export', params={'folder_id': recon['id']})
    files = unzip(response.content)
    archived = unzip(client.get(f'{notes_url()}/export', params={'folder_id': recon['id'], 'archived': True}).content)
    chosen = unzip(client.get(f'{notes_url()}/export', params={'ids': [outside['id'], first['id']]}).content)

    assert response.headers['content-type'] == 'application/zip' and 'filename="recon.zip"' in response.headers['content-disposition']
    assert sorted(files) == ['recon/api/endpoints.md', 'recon/login-2.md', 'recon/login.md']
    assert response.headers['x-phantom-entries'] == '3' and JWT not in str(files)
    assert 'recon/api/old.md' in archived
    assert sorted(chosen) == ['outside.md', 'recon/login.md']
    assert client.get(f'{notes_url()}/export', params={'ids': [4242]}).status_code == 404
