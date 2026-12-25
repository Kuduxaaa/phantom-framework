"""
Every note backs a Markdown file (Phase G): notes made in Notes get their
file at once, notes from before get one from the startup backfill, names
come from titles made safe and unique, and `[[file:id]]` of a note's file
is the same reference as `[[note:id]]` in backlinks and the graph.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from app.core.files import note_file_name
from app.services.notes.backing import backfill_note_files
from tests.files_support import create as create_file, files_url, get, sha, upload
from tests.notes_support import create as create_note, folder, notes_url, read as read_note, run_sql


def files_of(client: TestClient, ) -> List[Dict[str, Any]]:
    """
    Every file of a workspace, trashed ones left out.
    """

    response = client.get(files_url(), params={'limit': 500})

    assert response.status_code == 200, response.text

    return response.json()['items']


def backfill(client: TestClient) -> int:
    """
    Run the startup backfill against the test database.
    """

    return client.portal.call(backfill_note_files, client.app.state.container.session_factory)


def test_names_are_safe_and_unique() -> None:
    """
    Titles become names every filesystem takes, unique in the folder.
    """

    assert note_file_name('Login bypass', set()) == 'Login bypass.md'
    assert note_file_name('a/b: c?', set()) == 'a b c.md'
    assert note_file_name('  ...  ', set()) == 'Untitled.md'
    assert note_file_name('CON', set()) == 'CON_.md'
    assert note_file_name('Plan', {'plan.md'}) == 'Plan (2).md'
    assert note_file_name('Plan', {'plan.md', 'plan (2).md'}) == 'Plan (3).md'
    assert len(note_file_name('é' * 400, set()).encode('utf-8')) <= 255


def test_a_note_made_in_notes_backs_a_file(client: TestClient, workspace: dict) -> None:
    """
    Creating a note creates its Markdown file in the note's folder.
    """

    place = folder(client, 'Recon')
    note = create_note(client, title='Login flow', body='# Steps', folder_id=place['id'])
    files = [item for item in files_of(client) if item['note_id'] == note['id']]

    assert len(files) == 1

    file = files[0]

    assert file['name'] == 'Login flow.md' and file['folder_id'] == place['id']
    assert file['kind'] == 'markdown' and file['source'] == 'note'
    assert file['sha256'] == sha(b'# Steps') and file['size'] == note['size']
    assert get(client, file['id'], '/text')['text'] == '# Steps'


def test_same_titles_get_distinct_names(client: TestClient, workspace: dict) -> None:
    """
    Two notes with one title in one folder get `x.md` and `x (2).md`,
    and an existing file of that name is never shadowed.
    """

    upload(client, 'Draft.md', b'\xff\xfe not utf-8')
    create_note(client, title='Draft')
    create_note(client, title='draft')

    names = sorted(item['name'] for item in files_of(client))

    assert names == ['Draft (2).md', 'Draft.md', 'draft (3).md']


def test_a_file_made_in_files_is_not_doubled(client: TestClient, workspace: dict) -> None:
    """
    A Markdown file made in Files keeps exactly one file row.
    """

    file = create_file(client, name='plan.md', text='x')

    assert [item['id'] for item in files_of(client) if item['note_id'] == file['note_id']] == [file['id']]
    assert backfill(client) == 0


def test_backfill_gives_old_notes_their_file(client: TestClient, workspace: dict) -> None:
    """
    Notes without a file (from before Phase G) get one at startup, with
    their folder and archive state; note ids, bodies and revisions stay.
    """

    first = create_note(client, title='Old one', body='kept [[note:1]]')
    second = create_note(client, title='Archived')

    client.post(f'{notes_url()}/{second["id"]}/archive')
    run_sql(client, 'DELETE FROM research_files WHERE note_id IS NOT NULL')

    revisions = run_sql(client, 'SELECT COUNT(*) FROM note_revisions')[0][0]

    assert files_of(client) == []
    assert backfill(client) == 2
    assert backfill(client) == 0

    names = {row[0]: (row[1], row[2] is not None) for row in run_sql(client, 'SELECT note_id, name, archived_at FROM research_files')}

    assert names == {first['id']: ('Old one.md', False), second['id']: ('Archived.md', True)}
    assert read_note(client, first['id'])['body'] == 'kept [[note:1]]'
    assert run_sql(client, 'SELECT COUNT(*) FROM note_revisions')[0][0] == revisions


def test_file_and_note_references_are_one(client: TestClient, workspace: dict) -> None:
    """
    `[[file:id]]` of a note's file counts as a backlink of the note, and
    the graph draws it to the note's node.
    """

    target = create_note(client, title='Target')
    file_id = next(item['id'] for item in files_of(client) if item['note_id'] == target['id'])
    by_file = create_note(client, title='By file', body=f'see [[file:{file_id}]]')
    by_note = create_note(client, title='By note', body=f'see [[note:{target["id"]}]]')

    resolved = read_note(client, by_file['id'])['links']

    assert resolved == [{'kind': 'file', 'id': file_id, 'label': 'Target.md', 'exists': True, 'alias': None}]
    assert {item['id'] for item in read_note(client, target['id'])['backlinks']} == {by_file['id'], by_note['id']}

    backlinks = client.get(f'{notes_url()}/backlinks', params={'kind': 'file', 'id': file_id}).json()

    assert {item['id'] for item in backlinks['notes']} == {by_file['id'], by_note['id']}

    graph = client.get(f'{notes_url()}/graph').json()
    edges = {(edge['source'], edge['target']) for edge in graph['edges']}

    assert (f'note:{by_file["id"]}', f'note:{target["id"]}') in edges
    assert not any(node['key'].startswith('file:') for node in graph['nodes'])


def test_plain_files_are_graph_nodes(client: TestClient, workspace: dict) -> None:
    """
    A reference to a file that is not a note is a file node, and a
    reference to another workspace's file reads as missing.
    """

    plain = upload(client, 'dump.bin', b'\x00\x01')
    note = create_note(client, title='Uses', body=f'[[file:{plain["id"]}]] and [[file:99999]]')
    links = read_note(client, note['id'])['links']

    assert [(item['label'], item['exists']) for item in links] == [('dump.bin', True), ('file 99999', False)]

    graph = client.get(f'{notes_url()}/graph').json()
    nodes = {node['key']: node for node in graph['nodes']}

    assert nodes[f'file:{plain["id"]}']['label'] == 'dump.bin' and nodes['file:99999']['exists'] is False


def test_the_first_title_names_the_file_and_later_ones_do_not(client: TestClient, workspace: dict) -> None:
    note = client.post(notes_url(), json={}).json()
    named = lambda: next(item['name'] for item in files_of(client) if item['note_id'] == note['id'])

    assert named() == 'Untitled.md'

    client.patch(f'{notes_url()}/{note["id"]}', json={'title': 'Login bypass'})
    assert named() == 'Login bypass.md'

    client.patch(f'{notes_url()}/{note["id"]}', json={'title': 'Something else'})
    assert named() == 'Login bypass.md'
