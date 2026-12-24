"""
File lifecycle tests: trash, restore (with a taken name), purge and
emptying the trash with their storage effects, statistics, starter
folders, folder deletion, workspace deletion and the start-up sweep.
"""

from fastapi.testclient import TestClient

from app.core.files import reference, sweep
from tests.files_support import PNG, create, files_url, folder, get, listing, objects, patch, post, storage, upload


def trash(client: TestClient, file_id: int, status: int = 200) -> dict:
    """
    Move a file to the trash.
    """

    response = client.delete(f'{files_url()}/{file_id}')

    assert response.status_code == status, response.text

    return response.json()


def test_trash_and_restore(client: TestClient, workspace: dict) -> None:
    """
    Trashed files leave every list but the trash, refuse changes, and come
    back under a free name when theirs was taken.
    """

    file = create(client, name='a.txt', text='one')
    trashed = trash(client, file['id'])

    assert trashed['state'] == 'trashed' and listing(client, state='all') == []
    assert listing(client, state='trashed') == ['a.txt']
    assert patch(client, file['id'], status=409, name='b.txt')['error']['details'] == {'reason': 'trashed'}
    assert trash(client, file['id'], status=409)['error']['code'] == 'invalid_state'

    create(client, name='A.txt', text='new')

    restored = post(client, file['id'], '/restore')

    assert restored['state'] == 'active' and restored['name'] == 'a (2).txt'
    assert post(client, file['id'], '/restore', status=409)['error']['details'] == {'reason': 'not_trashed'}


def test_purge_removes_rows_and_unshared_bytes(client: TestClient, workspace: dict) -> None:
    """
    Only trashed files are purged; bytes another file still references
    stay until that file goes too.
    """

    file = upload(client, 'shot.png', PNG)
    copy = post(client, file['id'], '/duplicate', status=201)

    assert post(client, file['id'], '/purge', status=409)['error']['details'] == {'reason': 'not_trashed'}

    trash(client, file['id'])
    post(client, file['id'], '/purge', status=204)

    assert get(client, file['id'], status=404)['error']['code'] == 'not_found'
    assert len(objects(client)) == 1

    trash(client, copy['id'])

    emptied = client.delete(f'{files_url()}/trash').json()

    assert emptied == {'purged': 1} and objects(client) == []
    assert get(client, copy['id'], status=404)['error']['code'] == 'not_found'


def test_storage_statistics(client: TestClient, workspace: dict) -> None:
    """
    Statistics count states, revisions and distinct stored bytes and name
    the largest files.
    """

    big = upload(client, 'shot.png', PNG)
    note = create(client, name='Plan.md', text='# Plan')
    old = create(client, name='old.txt', text='abc')

    write = client.put(f'{files_url()}/{old["id"]}/text', json={'text': 'abcd'})
    post(client, big['id'], '/duplicate', status=201)
    post(client, old['id'], '/archive')

    stats = client.get(f'{files_url()}/stats').json()

    assert write.status_code == 200
    assert stats['files'] == 4 and stats['archived'] == 1 and stats['archived_bytes'] == 4 and stats['note_backed'] == 1
    assert stats['revisions'] == 4 and stats['stored_bytes'] == len(PNG) + 3 + 4
    assert [item['name'] for item in stats['largest']][:2] == ['shot.png', 'shot copy.png']
    assert stats['limits']['max_note_bytes'] == 1_048_576 and note['note_id'] is not None


def test_starter_folders_are_offered_once(client: TestClient, workspace: dict) -> None:
    """
    Starter folders are created only where missing, shared with notes.
    """

    folder(client, 'evidence')

    created = client.post(f'{files_url()}/starter-folders')
    again = client.post(f'{files_url()}/starter-folders')
    tree = client.get('/api/v1/notes/folders').json()

    assert created.status_code == 201 and [item['name'] for item in created.json()] == ['Research', 'Payloads', 'Notes', 'Reports', 'Scripts', 'Documents', 'Attachments']
    assert again.json() == [] and len(tree) == 8


def test_deleting_a_folder_moves_its_files_up(client: TestClient, workspace: dict) -> None:
    """
    Files of a deleted folder move to its parent; a name clash there
    stops the deletion.
    """

    outer = folder(client, 'outer')
    inner = folder(client, 'inner', outer['id'])
    file = create(client, name='x.txt', text='1', folder_id=inner['id'])
    clash = create(client, name='X.TXT', text='2', folder_id=outer['id'])

    refused = client.delete(f'/api/v1/notes/folders/{inner["id"]}')

    assert refused.status_code == 409 and refused.json()['error']['details']['files'] == ['x.txt']

    patch(client, clash['id'], name='y.txt')

    assert client.delete(f'/api/v1/notes/folders/{inner["id"]}').status_code == 204
    assert get(client, file['id'])['folder_id'] == outer['id']



def test_sweep_removes_incomplete_and_orphaned_contents(client: TestClient, workspace: dict) -> None:
    """
    The start-up sweep keeps referenced contents only.
    """

    kept = upload(client, 'kept.txt', b'kept')
    layout = storage(client)
    orphan = layout.object_path('ab' * 32)

    for path in (orphan, layout.tmp / 'partial'):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'x')

    report = sweep(layout, {reference(kept['sha256'])})

    assert (report.tmp, report.objects) == (1, 1)
    assert [path.name for path in objects(client)] == [kept['sha256']]

