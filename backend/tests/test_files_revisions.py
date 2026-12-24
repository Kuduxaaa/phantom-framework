"""
File revision tests: history, downloading and restoring a revision
without copying bytes, and bounded retention that frees unreferenced
contents.
"""

from pathlib import Path

from fastapi.testclient import TestClient

from tests.files_support import create, files_url, get, limited_client, objects, post, sha, write


def test_history_download_and_restore(client: TestClient, workspace: dict) -> None:
    """
    A revision downloads as it was; restoring it adds a new revision that
    references the same stored bytes.
    """

    file = create(client, name='notes.txt', text='first')

    write(client, file['id'], 'second')

    old = get(client, file['id'], '/revisions/1')
    body = client.get(f'{files_url()}/{file["id"]}/revisions/1/content')
    restored = post(client, file['id'], '/revisions/1/restore')
    history = get(client, file['id'], '/revisions')

    assert old['sha256'] == sha(b'first') and old['current'] is False
    assert body.content == b'first' and body.headers['content-disposition'].startswith('attachment')
    assert restored['revision'] == 3 and restored['sha256'] == sha(b'first') and restored['version'] == 3
    assert [item['number'] for item in history] == [3, 2, 1] and history[0]['message'] == 'Restored revision 1'
    assert len(objects(client)) == 2
    assert get(client, file['id'], '/revisions/9', status=404)['error']['code'] == 'not_found'
    assert post(client, file['id'], '/revisions/2/restore?expected_version=1', status=409)['error']['code'] == 'conflict'


def test_retention_drops_old_revisions_and_their_bytes(tmp_path: Path) -> None:
    """
    Only the newest revisions are kept; contents no revision references
    any more are removed, shared ones stay.
    """

    with limited_client(tmp_path, FILES_REVISIONS_KEPT=3) as client:
        file = create(client, name='draft.txt', text='v1')

        create(client, name='copy.txt', text='v2')

        for text in ('v2', 'v3', 'v4', 'v5'):
            write(client, file['id'], text)

        history = get(client, file['id'], '/revisions')
        stored = {path.name for path in objects(client)}

        assert [item['number'] for item in history] == [5, 4, 3]
        assert stored == {sha(b'v2'), sha(b'v3'), sha(b'v4'), sha(b'v5')}
