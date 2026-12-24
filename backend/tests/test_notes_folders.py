"""
Note folder tests: the tree, sibling names, moves, depth and deletes
that keep every note.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from fastapi.testclient import TestClient

from tests.notes_support import create, folder, notes_url, read


def folders(client: TestClient, ) -> dict:
    """
    The workspace's folders by name.
    """

    return {item['name']: item for item in client.get(f'{notes_url()}/folders').json()}


def test_tree_names_and_counts(client: TestClient, workspace: dict) -> None:
    """
    Folders nest by parent; names are unique among siblings regardless of
    case but may repeat elsewhere; counts are direct active notes.
    """

    recon = folder(client, 'Recon')
    api = folder(client, 'api', parent_id=recon['id'])
    clash = folder(client, 'recon', status=409)

    folder(client, 'api')
    create(client, folder_id=api['id'])
    archived = create(client, folder_id=api['id'])
    client.post(f'{notes_url()}/{archived["id"]}/archive')

    listed = client.get(f'{notes_url()}/folders').json()

    assert clash['error']['code'] == 'conflict'
    assert [(item['name'], item['parent_id']) for item in listed] == [('api', recon['id']), ('api', None), ('Recon', None)]
    assert [item['note_count'] for item in listed] == [1, 0, 0]
    assert client.post(f'{notes_url()}/folders', json={'name': 'a/b'}).status_code == 422
    assert folder(client, 'x', parent_id=4242, status=404)['error']['code'] == 'not_found'


def test_rename_and_move(client: TestClient, workspace: dict) -> None:
    """
    A folder renames and moves with its contents; it cannot move inside
    itself or onto a sibling's name.
    """

    recon = folder(client, 'recon')
    api = folder(client, 'api', parent_id=recon['id'])
    other = folder(client, 'other')
    url = f'{notes_url()}/folders'

    renamed = client.patch(f'{url}/{api["id"]}', json={'name': 'API v2'}).json()
    moved = client.patch(f'{url}/{api["id"]}', json={'parent_id': other['id']}).json()
    loop = client.patch(f'{url}/{recon["id"]}', json={'parent_id': recon['id']})
    top = client.patch(f'{url}/{api["id"]}', json={'parent_id': None}).json()

    folder(client, 'inner', parent_id=api['id'])
    nested = client.patch(f'{url}/{api["id"]}', json={'parent_id': folders(client)['inner']['id']})
    taken = client.patch(f'{url}/{api["id"]}', json={'name': 'RECON'})

    assert renamed['name'] == 'API v2' and moved['parent_id'] == other['id'] and top['parent_id'] is None
    assert loop.status_code == 422 and nested.status_code == 422 and taken.status_code == 409


def test_depth_is_bounded(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Folders nest at most eight levels; a move that would go deeper is
    refused too; so is a folder past the workspace bound.
    """

    parent = None

    for level in range(8):
        parent = folder(client, f'level {level}', parent_id=parent)['id']

    deep = folder(client, 'too deep', parent_id=parent, status=422)
    branch = folder(client, 'branch')
    folder(client, 'leaf', parent_id=branch['id'])
    move = client.patch(f'{notes_url()}/folders/{branch["id"]}', json={'parent_id': parent})

    assert deep['error']['details'] == {'field': 'parent_id', 'limit': 8}
    assert move.status_code == 422

    monkeypatch.setattr('app.services.notes.folder_service.MAX_FOLDERS_PER_WORKSPACE', 10)

    assert folder(client, 'one more', status=422)['error']['details'] == {'limit': 10}


def test_delete_moves_contents_to_the_parent(client: TestClient, workspace: dict) -> None:
    """
    Deleting a folder keeps its notes and subfolders, one level up; a
    subfolder whose name the parent already uses blocks the delete.
    """

    recon = folder(client, 'recon')
    api = folder(client, 'api', parent_id=recon['id'])
    deep = folder(client, 'deep', parent_id=api['id'])
    note = create(client, title='Kept', folder_id=api['id'])
    url = f'{notes_url()}/folders'

    assert client.delete(f'{url}/{api["id"]}').status_code == 204
    assert read(client, note['id'])['folder_id'] == recon['id']
    assert folders(client)['deep']['parent_id'] == recon['id']

    folder(client, 'deep')
    blocked = client.delete(f'{url}/{recon["id"]}')

    assert blocked.status_code == 409 and blocked.json()['error']['details'] == {'field': 'name', 'names': ['deep']}
    assert client.patch(f'{url}/{deep["id"]}', json={'name': 'deeper'}).status_code == 200
    assert client.delete(f'{url}/{recon["id"]}').status_code == 204
    assert read(client, note['id'])['folder_id'] is None


def test_concurrent_creates_with_one_name_keep_one(client: TestClient, workspace: dict) -> None:
    """
    Two requests creating the same folder name at the same moment end
    with one folder and one conflict, never two folders.
    """

    url = '/api/v1/notes/folders'

    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = sorted(pool.map(lambda _: client.post(url, json={'name': 'Recon'}).status_code, range(4)))

    names = [item['name'] for item in client.get(url).json() if item['name'].lower() == 'recon']

    assert codes == [201, 409, 409, 409]
    assert names == ['Recon']
