"""
Note revision tests: autosave coalescing, new revisions after the
window or another writer, restore, pruning and ownership.
"""

import pytest

from fastapi.testclient import TestClient

from tests.notes_support import age_revisions, create, notes_url, patch, read, revisions
from tests.test_mcp import tool


def test_rapid_saves_share_one_revision(client: TestClient, workspace: dict) -> None:
    """
    Saves by the same writer within the window update the newest
    revision; it always equals the note.
    """

    note = create(client, title='Draft', body='a')

    for body in ('ab', 'abc', 'abcd'):
        patch(client, note['id'], body=body)

    listed = revisions(client, note['id'])
    detail = client.get(f'{notes_url()}/{note["id"]}/revisions/{listed[0]["id"]}').json()

    assert len(listed) == 1 and listed[0]['size'] == 4 and detail['body'] == 'abcd'
    assert listed[0]['updated_at'] >= listed[0]['created_at']


def test_new_revision_after_the_window_and_none_without_change(client: TestClient, workspace: dict) -> None:
    """
    A save after the window starts a revision; a save that changes
    neither title nor body records nothing.
    """

    note = create(client, title='Draft', body='one')

    age_revisions(client, note['id'])
    patch(client, note['id'], body='two')
    age_revisions(client, note['id'])
    patch(client, note['id'], body='two', pinned=True)

    listed = revisions(client, note['id'])

    assert [item['size'] for item in listed] == [3, 3]
    assert read(client, note['id'])['revision_count'] == 2


def test_another_writer_starts_a_revision(client: TestClient, workspace: dict) -> None:
    """
    An agent's save right after the user's is kept apart, with its actor.
    """

    note = create(client, title='Shared', body='user text')

    tool(client, 'note_update', note_id=note['id'], append='agent text')

    listed = revisions(client, note['id'])

    assert [item['actor'] for item in listed] == ['agent', 'user']


def test_restore_brings_content_back_as_a_new_revision(client: TestClient, workspace: dict) -> None:
    """
    Restoring an old revision sets title and body and records the restore
    as the newest revision, even inside the window.
    """

    note = create(client, title='First title', body='see [[flow:5]]')

    age_revisions(client, note['id'])
    patch(client, note['id'], title='Second title', body='rewritten')

    oldest = revisions(client, note['id'])[-1]
    restored = client.post(f'{notes_url()}/{note["id"]}/revisions/{oldest["id"]}/restore').json()
    listed = revisions(client, note['id'])

    assert restored['title'] == 'First title' and restored['body'] == 'see [[flow:5]]'
    assert [link['id'] for link in restored['links']] == [5]
    assert len(listed) == 3 and listed[0]['title'] == 'First title'


def test_oldest_revisions_are_pruned(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Past the revision bound the oldest revisions go; the newest stays.
    """

    monkeypatch.setattr('app.services.notes.content.MAX_REVISIONS_PER_NOTE', 3)

    note = create(client, body='v0')

    for index in range(1, 6):
        age_revisions(client, note['id'])
        patch(client, note['id'], body=f'v{index}')

    listed = revisions(client, note['id'])
    newest = client.get(f'{notes_url()}/{note["id"]}/revisions/{listed[0]["id"]}').json()

    assert len(listed) == 3 and newest['body'] == 'v5'


def test_revisions_belong_to_their_note(client: TestClient, workspace: dict) -> None:
    """
    A revision id of another note is not found under this one.
    """

    first = create(client, body='a')
    second = create(client, body='b')
    other = revisions(client, second['id'])[0]

    response = client.get(f'{notes_url()}/{first["id"]}/revisions/{other["id"]}')
    restore = client.post(f'{notes_url()}/{first["id"]}/revisions/{other["id"]}/restore')

    assert response.status_code == 404 and restore.status_code == 404
    assert read(client, first['id'])['body'] == 'a'
