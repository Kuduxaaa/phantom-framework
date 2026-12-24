"""
Research note REST tests: create (empty and from templates), change,
tags, archive and restore, delete, events and limits.
"""

import pytest

from fastapi.testclient import TestClient

from app.core.notes import limits
from tests.annotations_support import tag
from tests.notes_support import create, folder, notes_url, page, patch, read, run_sql, titles
from tests.payloads_support import events


def test_create_empty_note_and_read_it_back(client: TestClient, workspace: dict) -> None:
    """
    A note without fields is "Untitled" and empty, written by the user,
    with one revision.
    """

    note = create(client)
    fetched = read(client, note['id'])

    assert note['title'] == 'Untitled' and note['body'] == '' and note['actor'] == 'user'
    assert note['folder_id'] is None and note['pinned'] is False
    assert note['revision_count'] == 1 and note['links'] == [] and note['backlinks'] == []
    assert fetched == note


def test_templates_are_listed_and_fill_new_notes(client: TestClient, workspace: dict) -> None:
    """
    Every built-in template is listed; a note made from one takes its
    title (dated for the journal) and body unless given, and counts its
    task items.
    """

    listed = client.get(f'{notes_url()}/templates').json()
    journal = create(client, template='journal')
    checklist = create(client, template='checklist', title='API checklist')
    finding = create(client, template='finding', body='# Mine')

    assert [item['name'] for item in listed] == ['journal', 'hypothesis', 'checklist', 'timeline', 'finding']
    assert journal['title'].startswith('Journal 20') and '## Leads' in journal['body'] and journal['template'] == 'journal'
    assert checklist['title'] == 'API checklist' and checklist['tasks_total'] == 10 and checklist['tasks_done'] == 0
    assert finding['body'] == '# Mine' and finding['template'] == 'finding'
    assert client.post(notes_url(), json={'template': 'novel'}).status_code == 422


def test_update_changes_only_sent_fields(client: TestClient, workspace: dict) -> None:
    """
    Title, body, pin, template and folder change independently; nulls
    move the note to the top level and clear the template; the body is
    stored exactly as sent.
    """

    recon = folder(client, 'recon')
    note = create(client, title='Login', body='first', template='hypothesis', folder_id=recon['id'])

    body = '  - [x] done\n- [ ] open\n\n```\n- [ ] in code\n```\n'
    changed = patch(client, note['id'], body=body, pinned=True)
    moved = patch(client, note['id'], folder_id=None, template=None)
    renamed = patch(client, note['id'], title='Login flow')

    assert changed['body'] == body and changed['title'] == 'Login' and changed['pinned'] is True
    assert changed['tasks_total'] == 2 and changed['tasks_done'] == 1 and changed['folder_id'] == recon['id']
    assert moved['folder_id'] is None and moved['template'] is None and moved['pinned'] is True
    assert renamed['title'] == 'Login flow' and renamed['body'] == body
    assert patch(client, note['id'], status=404, folder_id=99999)['error']['code'] == 'not_found'
    assert client.patch(f'{notes_url()}/{note["id"]}', json={'title': 'two\nlines'}).status_code == 422


def test_tags_are_workspace_tags_and_leave_with_the_tag(client: TestClient, workspace: dict) -> None:
    """
    Notes carry the workspace's research tags; a tag deleted elsewhere leaves
    every note; an unknown tag is refused with its id.
    """

    idor = tag(client, 'idor')
    auth = tag(client, 'auth')
    note = create(client, title='Tagged', tag_ids=[auth['id'], idor['id'], auth['id']])

    refused = patch(client, note['id'], status=422, tag_ids=[idor['id'], 4242])

    assert note['tag_ids'] == sorted([auth['id'], idor['id']])
    assert refused['error']['details'] == {'field': 'tag_ids', 'tag_ids': [4242]}
    assert titles(client, tag=idor['id']) == ['Tagged']
    assert client.delete(f'/api/v1/tags/{idor["id"]}').status_code == 204
    assert read(client, note['id'])['tag_ids'] == [auth['id']]
    assert patch(client, note['id'], tag_ids=None)['tag_ids'] == []


def test_archive_restore_and_delete(client: TestClient, workspace: dict) -> None:
    """
    Archived notes leave the default list and appear with archived=true;
    restore brings them back; delete removes the note and its revisions.
    """

    note = create(client, title='Old lead', body='text')
    url = f'{notes_url()}/{note["id"]}'

    archived = client.post(f'{url}/archive').json()

    assert archived['archived_at'] is not None
    assert titles(client) == [] and titles(client, archived=True) == ['Old lead']

    restored = client.post(f'{url}/restore').json()

    assert restored['archived_at'] is None and titles(client) == ['Old lead']
    assert client.delete(url).status_code == 204
    assert read(client, note['id'], status=404)['error']['code'] == 'not_found'
    assert run_sql(client, 'SELECT COUNT(*) FROM note_revisions WHERE note_id = :id', id=note['id'])[0][0] == 0


def test_events_carry_no_body(client: TestClient, workspace: dict) -> None:
    """
    `note.updated` announces creation and changes with the summary only;
    `note.deleted` the id; neither carries body text or the excerpt.
    """

    subscription = client.app.state.container.bus.subscribe()

    note = create(client, title='Secrets', body='token abc123')
    patch(client, note['id'], body='token def456')
    client.delete(f'{notes_url()}/{note["id"]}')

    seen = [event for event in events(client, subscription) if event['type'].startswith('note.')]
    subscription.close()

    assert [(event['type'], event['data'].get('action')) for event in seen] == [
        ('note.updated', 'created'),
        ('note.updated', 'updated'),
        ('note.deleted', None),
    ]
    assert seen[2]['data'] == {'id': note['id']}
    assert 'abc123' not in str(seen) and 'def456' not in str(seen) and 'excerpt' not in seen[0]['data']['note']


def test_limits_refuse_and_store_nothing(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A body over 1 MiB, more than 500 references, more than 32 tags or a
    title over 200 characters are refused; so is a note past the workspace
    bound, and the stored note is unchanged.
    """

    note = create(client, title='Bounded', body='kept')
    url = f'{notes_url()}/{note["id"]}'

    big = patch(client, note['id'], status=422, body='é' * (limits.MAX_BODY_BYTES // 2 + 1))
    links = patch(client, note['id'], status=422, body=' '.join(f'[[flow:{index}]]' for index in range(501)))

    assert big['error']['details']['field'] == 'body' and big['error']['details']['limit'] == limits.MAX_BODY_BYTES
    assert links['error']['details'] == {'field': 'body', 'limit': 500, 'links': 501}
    assert client.patch(url, json={'tag_ids': list(range(1, 34))}).status_code == 422
    assert client.patch(url, json={'title': 'x' * 201}).status_code == 422
    assert read(client, note['id'])['body'] == 'kept'

    monkeypatch.setattr('app.services.notes.note_service.MAX_NOTES_PER_WORKSPACE', 2)
    create(client)

    assert create(client, status=422)['error']['details'] == {'limit': 2}
    assert len(page(client)['items']) == 2
