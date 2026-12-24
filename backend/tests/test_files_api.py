"""
Workspace file API tests: upload, create by name and path, list and filter,
metadata, download headers, rename, move, tags, bookmarks, duplicate
and archive.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import tag
from tests.files_support import PNG, content, create, files_url, folder, get, listing, objects, patch, post, sha, storage, upload


def test_upload_lists_reads_and_downloads(client: TestClient, workspace: dict) -> None:
    """
    An upload is stored once by checksum, described by its metadata and
    downloaded byte for byte as an attachment with safe headers.
    """

    data = b'GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n'
    file = upload(client, 'request.txt', data)

    assert file['kind'] == 'text' and file['mime'] == 'text/plain' and file['extension'] == 'txt'
    assert file['size'] == len(data) and file['sha256'] == sha(data)
    assert file['revision'] == 1 and file['version'] == 1 and file['state'] == 'active' and file['editable'] is True
    assert file['source'] == 'upload' and file['origin'] == 'request.txt'
    assert file['actor'] == 'user' and file['creator'] == 'user' and file['agent_id'] is None
    assert get(client, file['id']) == file
    assert listing(client) == ['request.txt']

    response = content(client, file['id'])

    assert response.status_code == 200 and response.content == data
    assert response.headers['content-disposition'].startswith('attachment; filename="request.txt"')
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['cache-control'] == 'no-store'
    assert 'sandbox' in response.headers['content-security-policy']
    assert response.headers['x-phantom-sha256'] == sha(data)

    path = objects(client)

    assert [item.name for item in path] == [sha(data)]
    assert list(storage(client).tmp.iterdir()) == []


def test_create_by_name_and_by_path(client: TestClient, workspace: dict) -> None:
    """
    Text files are created by name in a folder or by a relative path
    through existing folders; a missing folder is not found.
    """

    evidence = folder(client, 'Evidence')
    login = folder(client, 'login', evidence['id'])

    by_name = create(client, name='scope.txt', text='in scope: 127.0.0.1\n', folder_id=evidence['id'])
    by_path = create(client, path='evidence/LOGIN/req.http', text='POST /login\n')
    relative = create(client, path='login/token.txt', folder_id=evidence['id'], text='x')
    missing = create(client, status=404, path='Evidence/nowhere/x.txt', text='x')
    both = create(client, status=422, name='a.txt', path='b.txt')

    assert by_name['folder_id'] == evidence['id'] and by_name['source'] == 'created' and by_name['size'] == 20
    assert by_path['folder_id'] == login['id'] and by_path['name'] == 'req.http'
    assert relative['folder_id'] == login['id']
    assert missing['error']['code'] == 'not_found' and both['error']['details'] == {'field': 'name'}
    assert listing(client, folder_id=evidence['id'], recursive=True) == ['req.http', 'scope.txt', 'token.txt']
    assert listing(client, unfiled=True) == []


def test_rename_move_tag_and_bookmark(client: TestClient, workspace: dict) -> None:
    """
    Metadata changes keep the id, bump the version and are checked: a
    taken name is a conflict, a foreign tag is refused.
    """

    shelf = folder(client, 'shelf')
    idor = tag(client, 'idor')
    file = create(client, name='draft.txt', text='a')

    create(client, name='other.txt', text='b')

    renamed = patch(client, file['id'], name='final.log')
    clash = patch(client, file['id'], status=409, name='OTHER.txt')
    moved = patch(client, file['id'], folder_id=shelf['id'], tag_ids=[idor['id']], pinned=True)
    back = patch(client, file['id'], folder_id=None)
    foreign = patch(client, file['id'], status=422, tag_ids=[9999])

    assert renamed['id'] == file['id'] and renamed['name'] == 'final.log' and renamed['extension'] == 'log'
    assert renamed['version'] == 2 and clash['error']['details'] == {'field': 'name'}
    assert moved['folder_id'] == shelf['id'] and moved['tag_ids'] == [idor['id']] and moved['pinned'] is True
    assert back['folder_id'] is None and back['version'] == 4 and back['tag_ids'] == [idor['id']]
    assert foreign['error']['details']['tag_ids'] == [9999]


def test_filters_search_and_sorting(client: TestClient, workspace: dict) -> None:
    """
    Lists filter by kind, tag, bookmark and name words, sort by size and
    report the total.
    """

    idor = tag(client, 'idor')

    upload(client, 'screen.png', PNG)
    create(client, name='Login notes.txt', text='x' * 50, tag_ids=[idor['id']], pinned=True)
    create(client, name='payloads.txt', text='x')

    page = client.get(files_url(), params={'sort': 'size', 'order': 'desc', 'limit': 2}).json()

    assert [item['name'] for item in page['items']] == ['screen.png', 'Login notes.txt'] and page['total'] == 3
    assert listing(client, kind='image') == ['screen.png']
    assert listing(client, tag=idor['id']) == ['Login notes.txt']
    assert listing(client, pinned=True) == ['Login notes.txt']
    assert listing(client, search='LOGIN not') == ['Login notes.txt']
    assert listing(client, search='100%') == []


def test_duplicate_shares_content(client: TestClient, workspace: dict) -> None:
    """
    A copy gets a free copy name and its own revision, and references the
    same stored bytes.
    """

    file = upload(client, 'shot.png', PNG)
    first = post(client, file['id'], '/duplicate', status=201)
    second = post(client, file['id'], '/duplicate', status=201)
    named = post(client, file['id'], '/duplicate', status=201, name='evidence.png')

    assert [first['name'], second['name'], named['name']] == ['shot copy.png', 'shot copy 2.png', 'evidence.png']
    assert first['sha256'] == file['sha256'] and first['source'] == 'duplicate' and first['origin'] == f'file:{file["id"]}'
    assert len(objects(client)) == 1


def test_archive_and_unarchive(client: TestClient, workspace: dict) -> None:
    """
    Archived files leave the default list but stay readable.
    """

    file = create(client, name='old.txt', text='kept')
    archived = post(client, file['id'], '/archive')

    assert archived['state'] == 'archived' and listing(client) == []
    assert listing(client, state='archived') == ['old.txt'] and listing(client, state='all') == ['old.txt']
    assert content(client, file['id']).content == b'kept'
    assert post(client, file['id'], '/unarchive')['state'] == 'active'
