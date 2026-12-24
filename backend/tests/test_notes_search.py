"""
Note list tests: search terms and ranking, literal wildcards, keyset
pages, and the folder, tag, pin, template, open-task and author filters.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import tag
from tests.notes_support import create, folder, page, patch, titles
from tests.test_mcp import tool


def test_search_needs_every_term_case_insensitively(client: TestClient, workspace: dict) -> None:
    """
    Each word must appear in the title or the body, in any case.
    """

    create(client, title='Login flow', body='Session cookie survives LOGOUT')
    create(client, title='Upload', body='session fixation idea')
    create(client, title='Other', body='nothing')

    assert titles(client, search='SESSION') == ['Upload', 'Login flow']
    assert titles(client, search='session logout') == ['Login flow']
    assert titles(client, search='session missing') == []


def test_title_matches_rank_first(client: TestClient, workspace: dict) -> None:
    """
    Notes whose title holds more of the terms come before newer notes
    that match only in the body.
    """

    create(client, title='IDOR on invoices', body='invoice ids are sequential')
    create(client, title='Invoices', body='nothing about idor here')
    create(client, title='Journal', body='idor invoices to check')

    assert titles(client, search='idor invoices') == ['IDOR on invoices', 'Invoices', 'Journal']


def test_wildcards_match_literally(client: TestClient, workspace: dict) -> None:
    """
    `%` and `_` in a search are characters, not patterns.
    """

    create(client, title='Percent', body='discount 100% off')
    create(client, title='Underscore', body='user_id parameter')
    create(client, title='Plain', body='userXid 100 off')

    assert titles(client, search='100%') == ['Percent']
    assert titles(client, search='user_id') == ['Underscore']


def test_keyset_pages_cover_every_note_once(client: TestClient, workspace: dict) -> None:
    """
    Pages follow each other through `next_cursor` without repeats or
    gaps, newest change first, with and without a search; a bad cursor is
    refused.
    """

    created = [create(client, title=f'Note {index}', body='common')['id'] for index in range(5)]
    patch(client, created[0], body='common, edited last')

    for query in ({}, {'search': 'common'}):
        seen = []
        cursor = None

        while True:
            result = page(client, limit=2, **query, **({'cursor': cursor} if cursor else {}))
            seen.extend(item['id'] for item in result['items'])
            cursor = result['next_cursor']

            if not cursor:
                break

        assert seen == [created[0], *reversed(created[1:])]

    assert page(client, status=422, cursor='not-a-cursor')['error']['details'] == {'field': 'cursor'}


def test_filters_combine(client: TestClient, workspace: dict) -> None:
    """
    Folder (direct or recursive), top level only, tag, pin and template
    filters all must hold.
    """

    recon = folder(client, 'recon')
    api = folder(client, 'api', parent_id=recon['id'])
    auth = tag(client, 'auth')

    create(client, title='Top', pinned=True, tag_ids=[auth['id']])
    create(client, title='In recon', folder_id=recon['id'], template='journal')
    create(client, title='In api', folder_id=api['id'], tag_ids=[auth['id']], pinned=True)

    assert titles(client, folder_id=recon['id']) == ['In recon']
    assert titles(client, folder_id=recon['id'], recursive=True) == ['In api', 'In recon']
    assert titles(client, unfiled=True) == ['Top']
    assert titles(client, tag=auth['id'], pinned=True) == ['In api', 'Top']
    assert titles(client, tag=auth['id'], folder_id=api['id']) == ['In api']
    assert titles(client, template='journal') == ['In recon']
    assert titles(client, pinned=False) == ['In recon']
    assert page(client, status=404, folder_id=4242)['error']['code'] == 'not_found'


def test_summaries_carry_excerpt_and_counts_but_no_body(client: TestClient, workspace: dict) -> None:
    """
    List rows have a one-line excerpt, task and reference counts, and no
    body.
    """

    create(client, title='Plan', body='First   line\n\n- [x] one\n- [ ] two\n[[flow:1]] [[flow:2]]')

    row = page(client)['items'][0]

    assert 'body' not in row and row['excerpt'].startswith('First line one two')
    assert row['tasks_total'] == 2 and row['tasks_done'] == 1 and row['link_count'] == 2


def test_open_tasks_and_author_filter_on_the_server(client: TestClient, workspace: dict) -> None:
    """
    `open_tasks` keeps notes with unticked items; `actor` keeps notes last
    written by the user or by an agent; both combine with paging.
    """

    create(client, title='Open', body='- [ ] check reset\n- [x] done')
    create(client, title='Finished', body='- [x] all done')
    create(client, title='Plain', body='no tasks')

    shared = create(client, title='Shared', body='- [ ] agent will look')

    tool(client, 'note_update', note_id=shared['id'], append='agent text')

    assert sorted(titles(client, open_tasks=True)) == ['Open', 'Shared']
    assert titles(client, actor='agent') == ['Shared']
    assert 'Shared' not in titles(client, actor='user')
    assert titles(client, open_tasks=True, actor='user') == ['Open']
    assert page(client, open_tasks=True, limit=1)['next_cursor'] is not None

    page(client, 422, actor='robot')
