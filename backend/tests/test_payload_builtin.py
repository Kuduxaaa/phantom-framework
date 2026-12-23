"""
Built-in payload lists: shipped with the app, read-only, hidden from the
normal listing, hideable and copyable, and synced from their files.
"""

import json

from pathlib import Path

from fastapi.testclient import TestClient

from app.services.payloads import sync_builtin_payloads
from app.services.payloads.seed import BuiltinPayloadSeeder
from tests.payloads_support import base


def builtins(client: TestClient) -> list:
    """
    The shipped built-in lists.
    """

    return client.get(f'{base()}/collections', params={'builtin': 'only'}).json()


def test_builtin_lists_are_shipped_read_only_and_out_of_the_normal_listing(client: TestClient, vault: dict) -> None:
    """
    The install ships many global, read-only starter lists with items;
    they stay out of the default listing and appear only when asked for.
    """

    shipped = builtins(client)

    assert len(shipped) >= 20
    assert all(item['builtin'] and item['read_only'] and item['scope'] == 'global' for item in shipped)
    assert all(item['item_count'] > 0 and item['description'] for item in shipped)

    default = client.get(f'{base()}/collections').json()

    assert not any(item['builtin'] for item in default)
    assert any(item['builtin'] for item in client.get(f'{base(vault["id"])}/collections', params={'builtin': 'include'}).json())


def test_builtin_lists_cannot_be_changed_but_can_be_copied_and_hidden(client: TestClient, vault: dict) -> None:
    """
    A built-in refuses edits and deletion, is copied into a vault as an
    editable list, and can be hidden (archived) and restored.
    """

    one = builtins(client)[0]
    url = f'{base()}/collections/{one["id"]}'

    assert client.patch(url, json={'name': 'mine'}).status_code == 409
    assert client.delete(url).status_code == 409
    assert client.post(f'{url}/items', json={'items': ['x']}).status_code == 409
    assert client.post(f'{url}/import', json={'content': 'x'}).status_code == 409
    assert client.post(f'{url}/items/normalize', json={'trim': True}).status_code == 409

    copy = client.post(f'{base(vault["id"])}/collections/{one["id"]}/duplicate', json={'name': 'My copy', 'target': 'vault'})

    assert copy.status_code == 201
    made = copy.json()

    assert made['builtin'] is False and made['read_only'] is False and made['vault_id'] == vault['id']
    assert made['item_count'] == one['item_count']
    assert client.post(f'{base(vault["id"])}/collections/{made["id"]}/items', json={'items': ['x']}).status_code == 201

    archived = client.post(f'{url}/archive')

    assert archived.status_code == 200 and archived.json()['archived'] is True
    assert client.post(f'{url}/restore').status_code == 200


def test_resync_keeps_the_hidden_choice(client: TestClient) -> None:
    """
    Syncing the built-ins again never touches the user's choice to hide one.
    """

    container = client.app.state.container
    one = builtins(client)[0]

    client.post(f'{base()}/collections/{one["id"]}/archive')

    async def resync() -> None:
        """
        Run the seeder against the shipped files again.
        """

        await sync_builtin_payloads(container.session_factory, container.bus)

    client.portal.call(resync)

    again = client.get(f'{base()}/collections/{one["id"]}').json()

    assert again['archived'] is True


def test_seeder_creates_updates_and_removes_from_files(client: TestClient, tmp_path: Path) -> None:
    """
    A new file becomes a list, a changed file replaces its items, and a
    removed file deletes its list.
    """

    container = client.app.state.container
    folder = tmp_path / 'builtin'
    folder.mkdir()

    def write(key: str, values: list) -> None:
        """
        Write one list file.
        """

        document = {'name': key.title(), 'category': 'fuzzing', 'purpose': 'A demo list', 'values': values}
        (folder / f'{key}.json').write_text(json.dumps(document), encoding='utf-8')

    async def sync() -> object:
        """
        Run the seeder against the folder in its own unit of work.
        """

        async with container.session_factory() as session:
            return await BuiltinPayloadSeeder(session, container.bus).sync(folder)

    write('demo-one', ['a', 'b'])
    write('demo-two', ['c'])
    first = client.portal.call(sync)

    assert set(first.created) == {'demo-one', 'demo-two'}

    assert client.portal.call(sync).unchanged == ['demo-one', 'demo-two']

    write('demo-one', ['a', 'b', 'c'])
    changed = client.portal.call(sync)

    assert changed.updated == ['demo-one'] and changed.unchanged == ['demo-two']

    (folder / 'demo-two.json').unlink()
    removed = client.portal.call(sync)

    assert removed.removed == ['demo-two']

    listed = {item['name']: item for item in builtins(client)}

    assert 'Demo-One' in listed and listed['Demo-One']['item_count'] == 3 and 'Demo-Two' not in listed
