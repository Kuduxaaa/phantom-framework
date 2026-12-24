"""
Workspace file safety tests: unsafe names and paths, Unicode normalisation,
type detection against the extension, quarantine, active content,
storage references and links, size limits and the workspace quota.
"""

import os
import sys

from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from app.core.exceptions import NotFoundError
from app.core.files import classify
from tests.files_support import ELF, HTML, PE, PNG, ZIP, content, create, files_url, get, limited_client, objects, storage, upload


@pytest.mark.parametrize('name', [
    '../secret.txt', 'a/b.txt', 'a\\b.txt', '..', '.', '   ', 'CON', 'nul.txt', 'Lpt1.log', 'report.',
    'tab\there.txt', 'line\nbreak.txt', 'invoice\u202etxt.exe', 'zero\u200bwidth.txt', 'a:b.txt', 'what?.txt', 'x' * 256,
])
def test_unsafe_names_are_refused(client: TestClient, workspace: dict, name: str) -> None:
    """
    Separators, traversal, reserved device names, control, format and
    direction override characters, Windows-invalid characters and names
    over 255 bytes are refused before anything is stored.
    """

    assert create(client, status=422, name=name, text='x')['error']['details'] == {'field': 'name'}
    assert upload(client, name, b'x', status=422)['error']['details'] == {'field': 'name'}
    assert objects(client) == []


@pytest.mark.parametrize('path', ['/etc/passwd', 'C:/Windows/x.txt', 'c:x.txt', '..\\x.txt', 'a/../b.txt', 'a//b.txt', './a.txt', 'a/b/'])
def test_unsafe_paths_are_refused(client: TestClient, workspace: dict, path: str) -> None:
    """
    Absolute paths, drive letters, backslashes and empty, `.` or `..`
    segments are refused.
    """

    assert create(client, status=422, path=path, text='x')['error']['details'] == {'field': 'path'}


def test_names_are_normalised_and_unique_ignoring_case(client: TestClient, workspace: dict) -> None:
    """
    Names are stored in NFC; decomposed and differently cased spellings of
    a name are the same name.
    """

    first = create(client, name='  Cafe\u0301 notes.TXT ', text='x')

    assert first['name'] == 'Caf\u00e9 notes.TXT' and first['extension'] == 'txt'
    assert create(client, status=409, name='caf\u00e9 NOTES.txt', text='y')['error']['code'] == 'conflict'
    assert upload(client, 'CAFE\u0301 notes.txt', b'z', status=409)['error']['code'] == 'conflict'


def test_type_comes_from_the_bytes(client: TestClient, workspace: dict) -> None:
    """
    Signatures win over extensions; disagreement is flagged.
    """

    image = upload(client, 'shot.png', PNG)
    disguised = upload(client, 'photo.jpg', PNG)
    binary_text = upload(client, 'notes.txt', bytes(range(256)))
    text_image = upload(client, 'fake.png', b'just words')
    archive = upload(client, 'report.docx', ZIP)

    assert image['mime'] == 'image/png' and image['kind'] == 'image' and image['flags'] == []
    assert disguised['mime'] == 'image/png' and disguised['flags'] == ['mime_mismatch']
    assert binary_text['kind'] == 'binary' and binary_text['flags'] == ['mime_mismatch'] and binary_text['editable'] is False
    assert text_image['kind'] == 'text' and text_image['flags'] == ['mime_mismatch']
    assert archive['kind'] == 'archive' and archive['flags'] == []


def test_executables_are_quarantined(client: TestClient, workspace: dict) -> None:
    """
    Native programs are quarantined whatever their name: never read as
    text, downloaded only with acknowledgement and then as opaque bytes;
    the hex preview stays available.
    """

    elf = upload(client, 'notes.txt', ELF)
    exe = upload(client, 'tool.exe', PE)

    assert elf['quarantined'] and elf['kind'] == 'executable' and elf['flags'] == ['executable', 'mime_mismatch']
    assert exe['quarantined'] and exe['flags'] == ['executable'] and exe['mime'] == 'application/vnd.microsoft.portable-executable'

    refused = content(client, elf['id'])
    text = get(client, elf['id'], '/text', status=422)
    preview = get(client, elf['id'], '/preview')
    allowed = content(client, elf['id'], acknowledge_risk=True)

    assert refused.status_code == 409 and refused.json()['error']['details'] == {'reason': 'quarantined'}
    assert text['error']['details'] == {'reason': 'quarantined'}
    assert preview['encoding'] == 'base64' and preview['length'] == len(ELF)
    assert allowed.status_code == 200 and allowed.content == ELF and allowed.headers['content-type'] == 'application/octet-stream'
    assert [item['id'] for item in client.get(files_url(), params={'quarantined': True}).json()['items']] == [elf['id'], exe['id']]


def test_scripts_and_active_content_are_flagged_not_run(client: TestClient, workspace: dict) -> None:
    """
    Scripts stay readable text; HTML is never served as HTML.
    """

    script = upload(client, 'run.sh', b'#!/bin/sh\nid\n')
    shebang = upload(client, 'exploit.py', b'#!/usr/bin/env python3\nprint(1)\n')
    page = upload(client, 'page.html', HTML)
    hidden = upload(client, 'page.txt', HTML)

    assert script['flags'] == ['script'] and not script['quarantined'] and script['editable']
    assert shebang['flags'] == ['script'] and shebang['mime'] == 'text/x-python'
    assert page['flags'] == ['active_content'] and page['mime'] == 'text/html'
    assert hidden['flags'] == ['active_content']

    download = content(client, page['id'])
    inline = content(client, page['id'], inline=True)

    assert download.headers['content-type'] == 'application/octet-stream' and download.headers['content-disposition'].startswith('attachment')
    assert inline.headers['content-type'] == 'text/plain; charset=utf-8' and 'sandbox' in inline.headers['content-security-policy']
    assert content(client, upload(client, 'a.zip', ZIP)['id'], inline=True).status_code == 422


def test_inline_images_are_sandboxed(client: TestClient, workspace: dict) -> None:
    """
    A proven image is shown inline with its type and a sandbox policy.
    """

    image = upload(client, 'shot.png', PNG)
    response = content(client, image['id'], inline=True)

    assert response.headers['content-type'] == 'image/png' and response.headers['content-disposition'].startswith('inline')
    assert 'sandbox' in response.headers['content-security-policy'] and response.headers['cross-origin-resource-policy'] == 'same-origin'


def test_storage_references_cannot_escape(client: TestClient, workspace: dict) -> None:
    """
    Only well-formed references of the caller's workspace resolve, and they
    always land inside the workspace's directory.
    """

    file = upload(client, 'a.txt', b'abc')
    ref = client.portal.call(_ref, client, file['id'])
    layout = storage(client)

    assert layout.resolve(ref).is_relative_to(layout.content_dir())

    for crafted in ('local:../../etc/passwd', ref.replace('local:', 's3:'), ''):
        with pytest.raises(NotFoundError):
            layout.resolve(crafted)


@pytest.mark.skipif(sys.platform == 'win32', reason='symbolic links need privileges on Windows')
def test_symbolic_links_in_storage_are_not_followed(client: TestClient, workspace: dict, tmp_path: Path) -> None:
    """
    Replacing stored content with a link to a file outside the storage
    never serves that file.
    """

    file = upload(client, 'a.txt', b'abc')
    outside = tmp_path / 'outside.txt'
    outside.write_text('host secret')

    stored = objects(client)[0]
    stored.unlink()
    os.symlink(outside, stored)

    response = content(client, file['id'])

    assert response.status_code == 404 and b'host secret' not in response.content
    assert get(client, file['id'], '/text', status=404)['error']['code'] == 'not_found'


def test_stored_files_are_private(client: TestClient, workspace: dict) -> None:
    """
    Contents and their directories are readable by the owner only.
    """

    if os.name != 'posix':
        pytest.skip('POSIX permissions')

    upload(client, 'a.txt', b'abc')

    stored = objects(client)[0]

    assert stored.stat().st_mode & 0o077 == 0 and stored.parent.stat().st_mode & 0o077 == 0


def test_file_limit_and_quota(tmp_path: Path) -> None:
    """
    Content over the file limit or the workspace's quota is refused with 413
    and nothing of it is kept, whether announced or streamed.
    """

    with limited_client(tmp_path, FILES_MAX_BYTES=1000, FILES_WORKSPACE_QUOTA=2500) as client:
        too_big = upload(client, 'big.bin', bytes(1001), status=413)

        def chunks():
            """
            A body without Content-Length that grows past the limit.
            """

            for _ in range(5):
                yield bytes(300)

        streamed = client.post(f'{files_url()}/upload', params={'name': 'stream.bin'}, content=chunks())

        assert too_big['error']['code'] == 'too_large' and too_big['error']['details'] == {'limit': 1000, 'reason': 'file'}
        assert streamed.status_code == 413
        assert objects(client) == [] and list(storage(client).tmp.iterdir()) == []

        upload(client, 'one.bin', b'\x01' + bytes(999))
        upload(client, 'two.bin', b'\x02' + bytes(999))
        upload(client, 'same.bin', b'\x02' + bytes(999), status=413)

        over = upload(client, 'three.bin', b'\x03' * 600, status=413)
        fits = upload(client, 'small.txt', b'x' * 500)
        stats = client.get(f'{files_url()}/stats').json()

        assert over['error']['details'] == {'limit': 500, 'reason': 'quota'}
        assert fits['size'] == 500 and stats['stored_bytes'] == 2500 and stats['quota_left'] == 0
        assert len(objects(client)) == 3


def test_classify_unit_cases() -> None:
    """
    The detector on its own: empty files are text, weak signatures need
    binary content, WebP is recognised.
    """

    assert classify('empty.txt', b'').kind == 'text'
    assert classify('MZ.txt', b'MZ is a prefix in plain text').kind == 'text'
    assert classify('a.webp', b'RIFF\x00\x00\x00\x00WEBPVP8 ').mime == 'image/webp'
    assert classify('notes.md', b'# Title\n').kind == 'markdown'
    assert classify('lib.so', b'\x7fELF').quarantined


async def _ref(client: TestClient, file_id: int) -> str:
    """
    The storage reference of a file, read from the database.
    """

    from sqlalchemy import select

    from app.models import ResearchFile

    async with client.app.state.container.session_factory() as session:
        return (await session.execute(select(ResearchFile.storage_ref).where(ResearchFile.id == file_id))).scalar_one()
