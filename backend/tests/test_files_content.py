"""
File content tests: text reads in slices, saves with optimistic
concurrency, replacing content, bounded previews and integrity checks.
"""

import base64

from fastapi.testclient import TestClient

from tests.files_support import PNG, content, create, files_url, get, objects, upload, write


def test_text_reads_in_slices(client: TestClient, workspace: dict) -> None:
    """
    Text is read by character from an offset, with the version to save
    against.
    """

    file = create(client, name='log.txt', text='héllo world')
    head = get(client, file['id'], '/text', length=5)
    tail = get(client, file['id'], '/text', offset=6)

    assert head == {**head, 'text': 'héllo', 'length': 5, 'total_chars': 11, 'truncated': True, 'version': 1}
    assert tail['text'] == 'world' and tail['truncated'] is False
    assert get(client, upload(client, 'a.png', PNG)['id'], '/text', status=422)['error']['details']['reason'] == 'binary'


def test_saves_create_revisions_and_refuse_stale_versions(client: TestClient, workspace: dict) -> None:
    """
    A save adds a revision and bumps the version; a save based on an old
    version is refused with the current one in the details.
    """

    file = create(client, name='plan.txt', text='one')
    saved = write(client, file['id'], 'two', expected_version=1, message='second draft')
    stale = write(client, file['id'], 'three', status=409, expected_version=1)
    blind = write(client, file['id'], 'four')

    assert saved['revision'] == 2 and saved['version'] == 2 and saved['size'] == 3
    assert stale['error']['code'] == 'conflict' and stale['error']['details'] == {'field': 'expected_version', 'version': 2, 'revision': 2}
    assert blind['revision'] == 3 and content(client, file['id']).content == b'four'

    revisions = get(client, file['id'], '/revisions')

    assert [item['number'] for item in revisions] == [3, 2, 1] and revisions[1]['message'] == 'second draft'
    assert revisions[0]['current'] is True and len(objects(client)) == 3


def test_binary_files_are_not_edited_as_text(client: TestClient, workspace: dict) -> None:
    """
    Text saves are for text files only.
    """

    image = upload(client, 'a.png', PNG)

    assert write(client, image['id'], 'x', status=422)['error']['details']['reason'] == 'binary'


def test_replacing_content_reads_the_type_again(client: TestClient, workspace: dict) -> None:
    """
    Raw bytes replace the content as a new revision, typed from the new
    bytes.
    """

    file = upload(client, 'capture.bin', b'plain words')
    response = client.put(f'{files_url()}/{file["id"]}/content', content=PNG, params={'expected_version': 1, 'message': 'real capture'})
    stale = client.put(f'{files_url()}/{file["id"]}/content', content=b'x', params={'expected_version': 1})

    assert file['kind'] == 'text'
    assert response.status_code == 200 and response.json()['kind'] == 'image' and response.json()['revision'] == 2
    assert stale.status_code == 409
    assert content(client, file['id']).content == PNG


def test_previews_are_bounded(client: TestClient, workspace: dict) -> None:
    """
    Text previews return text from a byte offset; binary previews return
    at most 64 KiB of base64 bytes.
    """

    text = create(client, name='big.txt', text='abc' * 10)
    blob = upload(client, 'blob.bin', bytes(100_000))

    first = get(client, text['id'], '/preview', offset=3)
    binary = get(client, blob['id'], '/preview')

    assert first['encoding'] == 'utf-8' and first['text'] == 'abc' * 9 and first['truncated'] is False
    assert binary['encoding'] == 'base64' and binary['length'] == 65_536 and binary['truncated'] is True
    assert base64.b64decode(binary['data']) == bytes(65_536)


def test_integrity_is_checked(client: TestClient, workspace: dict) -> None:
    """
    Changed bytes on disk are reported by verify and refused by text reads.
    """

    file = create(client, name='evidence.txt', text='original')

    assert get(client, file['id'], '/verify')['ok'] is True

    objects(client)[0].write_bytes(b'tampered')

    check = get(client, file['id'], '/verify')

    assert check['ok'] is False and check['expected'] == file['sha256'] and check['actual'] != file['sha256']
    assert get(client, file['id'], '/text', status=409)['error']['details'] == {'reason': 'integrity'}


def test_missing_content_is_reported(client: TestClient, workspace: dict) -> None:
    """
    Content removed from disk is a clear state error, not a crash.
    """

    file = create(client, name='gone.txt', text='x')

    objects(client)[0].unlink()

    response = content(client, file['id'])

    assert response.status_code == 409 and response.json()['error']['details'] == {'reason': 'missing'}
