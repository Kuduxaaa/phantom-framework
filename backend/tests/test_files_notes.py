"""
Markdown files and notes as one document: a Markdown file is a note,
edits on either side are the same edit, history is the note's, moves,
archive, trash, pins and tags are shared, deletes go together, and only
small UTF-8 Markdown becomes a note.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import tag
from tests.files_support import create, files_url, folder, get, objects, patch, post, sha, upload, write
from tests.notes_support import age_revisions, notes_url, patch as patch_note, read as read_note, revisions as note_revisions


def test_markdown_file_is_a_note(client: TestClient, workspace: dict) -> None:
    """
    Creating a Markdown file creates one note and stores no bytes.
    """

    file = create(client, name='Login bypass.md', text='# Login\n\nSee [[note:1]]')
    note = read_note(client, file['note_id'])

    assert file['kind'] == 'markdown' and file['mime'] == 'text/markdown' and file['editable'] is True
    assert note['title'] == 'Login bypass' and note['body'] == '# Login\n\nSee [[note:1]]'
    assert file['size'] == note['size'] and file['sha256'] == sha(note['body'].encode())
    assert get(client, file['id'], '/text')['text'] == note['body']
    assert objects(client) == []
    assert client.get(f'{files_url()}/{file["id"]}/content').content == note['body'].encode()


def test_edits_on_either_side_are_one_edit(client: TestClient, workspace: dict) -> None:
    """
    A save in Notes changes the file; a save in Files changes the note;
    both share the note's revisions and the file's version guards both.
    """

    file = create(client, name='journal.md', text='day 1')

    patch_note(client, file['note_id'], body='day 1\nday 2')

    after_note = get(client, file['id'])

    assert after_note['sha256'] == sha(b'day 1\nday 2') and after_note['version'] == 2 and after_note['size'] == 11
    assert write(client, file['id'], 'stale', status=409, expected_version=1)['error']['code'] == 'conflict'

    saved = write(client, file['id'], 'day 1\nday 2\nday 3', expected_version=2)

    assert saved['version'] == 3 and read_note(client, file['note_id'])['body'] == 'day 1\nday 2\nday 3'

    history = get(client, file['id'], '/revisions')
    notes_history = note_revisions(client, file['note_id'])

    assert [item['id'] for item in history] == [item['id'] for item in notes_history]
    assert all(item['note_revision'] for item in history) and history[0]['current'] is True

    one = get(client, file['id'], f'/revisions/{history[0]["number"]}')

    assert one['sha256'] == sha(b'day 1\nday 2\nday 3')


def test_restoring_a_revision_goes_through_the_note(client: TestClient, workspace: dict) -> None:
    """
    Restoring a note-backed file's revision restores the note.
    """

    file = create(client, name='a.md', text='first')
    note_id = file['note_id']

    age_revisions(client, note_id)
    write(client, file['id'], 'second')

    oldest = get(client, file['id'], '/revisions')[-1]
    restored = post(client, file['id'], f'/revisions/{oldest["number"]}/restore')

    assert read_note(client, note_id)['body'] == 'first' and restored['sha256'] == sha(b'first')


def test_moves_pins_tags_and_names(client: TestClient, workspace: dict) -> None:
    """
    Folder, pin and tags are the note's; the file name is the file's own.
    """

    shelf = folder(client, 'shelf')
    idor = tag(client, 'idor')
    file = create(client, name='Plan.md', text='x')

    moved = patch(client, file['id'], folder_id=shelf['id'], pinned=True, tag_ids=[idor['id']], name='Plan v2.md')
    note = read_note(client, file['note_id'])

    assert moved['folder_id'] == shelf['id'] and moved['pinned'] is True and moved['tag_ids'] == [idor['id']]
    assert note['folder_id'] == shelf['id'] and note['pinned'] is True and note['tag_ids'] == [idor['id']] and note['title'] == 'Plan'

    patch_note(client, file['note_id'], folder_id=None, pinned=False, tag_ids=[])

    back = get(client, file['id'])

    assert back['folder_id'] is None and back['pinned'] is False and back['tag_ids'] == [] and back['name'] == 'Plan v2.md'


def test_archive_trash_and_delete_stay_together(client: TestClient, workspace: dict) -> None:
    """
    Archiving the note archives the file; trashing the file archives the
    note; restoring brings both back; purging deletes the note, and
    deleting the note deletes the file.
    """

    file = create(client, name='a.md', text='x')

    client.post(f'{notes_url()}/{file["note_id"]}/archive')

    assert get(client, file['id'])['state'] == 'archived'

    client.post(f'{notes_url()}/{file["note_id"]}/restore')
    client.delete(f'{files_url()}/{file["id"]}')

    assert read_note(client, file['note_id'])['archived_at'] is not None

    restored = post(client, file['id'], '/restore')

    assert restored['state'] == 'active' and read_note(client, file['note_id'])['archived_at'] is None

    client.delete(f'{files_url()}/{file["id"]}')
    post(client, file['id'], '/purge', status=204)

    assert read_note(client, file['note_id'], status=404)['error']['code'] == 'not_found'

    other = create(client, name='b.md', text='y')

    assert client.delete(f'{notes_url()}/{other["note_id"]}').status_code == 204
    assert get(client, other['id'], status=404)['error']['code'] == 'not_found'


def test_only_small_utf8_markdown_becomes_a_note(client: TestClient, workspace: dict) -> None:
    """
    Uploaded Markdown up to 1 MiB of UTF-8 is a note (byte order mark
    dropped); larger or non-UTF-8 Markdown is a stored file.
    """

    small = upload(client, 'readme.md', '﻿# Readme\n'.encode('utf-8'))
    large = upload(client, 'dump.md', b'#' * 1_048_577)
    latin = upload(client, 'latin.md', 'café au lait'.encode('latin-1'))
    duplicate = post(client, small['id'], '/duplicate', status=201)

    assert small['note_id'] is not None and read_note(client, small['note_id'])['body'] == '# Readme\n'
    assert large['note_id'] is None and large['kind'] == 'markdown' and large['size'] == 1_048_577
    assert latin['note_id'] is None and latin['kind'] == 'binary'
    assert duplicate['note_id'] not in (None, small['note_id']) and duplicate['name'] == 'readme copy.md'
    assert write(client, small['id'], 'x' * 1_048_577, status=422)['error']['code'] == 'invalid_value'
