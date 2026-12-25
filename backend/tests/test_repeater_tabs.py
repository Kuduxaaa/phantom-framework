"""
Repeater tabs: create (empty, from a flow, from raw), read, change,
order, duplicate, close, reopen, delete, and the bounds on them.
"""

import pytest

from fastapi.testclient import TestClient

from app.services.repeater import tab_layout, tab_service
from tests.repeater_support import create, listing, patch, raw, tabs_url, verb
from tests.test_intruder_api import seed_flow


def test_create_read_and_change_a_tab(client: TestClient, workspace: dict) -> None:
    """
    A tab keeps its draft byte for byte, its target, settings and note;
    PATCH changes only the fields given and null clears host, port,
    name and note.
    """

    text = raw('/a?x=1', 'POST', ['Content-Type: text/plain'], '  body  \n')
    created = create(client, raw=text, scheme='http', host='[::1]', port=8080, name='Login', note='first try')

    assert created['raw'] == text and created['request_line'] == 'POST /a?x=1 HTTP/1.1'
    assert (created['scheme'], created['host'], created['port']) == ('http', '::1', 8080)
    assert created['settings'] == {'follow_redirects': False, 'timeout': 30, 'update_content_length': True}
    assert created['actor'] == 'user' and created['position'] == 0 and created['closed_at'] is None
    assert created['sending'] is False and created['send_count'] == 0 and created['last_send'] is None

    changed = patch(client, created['id'], name='Renamed', settings={'timeout': 5, 'follow_redirects': True})

    assert changed['name'] == 'Renamed' and changed['raw'] == text and changed['note'] == 'first try'
    assert changed['settings'] == {'follow_redirects': True, 'timeout': 5, 'update_content_length': True}

    cleared = patch(client, created['id'], host=None, port=None, name=None, note=None, raw='GET / HTTP/1.1\n\n')
    fetched = client.get(f'{tabs_url()}/{created["id"]}').json()

    assert cleared['host'] is None and cleared['port'] is None and cleared['name'] is None and cleared['note'] is None
    assert fetched['raw'] == 'GET / HTTP/1.1\n\n' and fetched['scheme'] == 'http'


def test_create_empty_and_from_a_flow(client: TestClient, workspace: dict) -> None:
    """
    An empty tab has an empty draft; a tab from a flow takes its request
    as text in its own HTTP version (pseudo-headers dropped) and endpoint,
    and remembers the flow; given fields replace what the flow fills in.
    """

    empty = create(client)
    flow_id = seed_flow(client)
    from_flow = create(client, flow_id=flow_id)
    renamed = create(client, flow_id=flow_id, host='other.test', name='Copy')

    assert empty['raw'] == '' and empty['scheme'] == 'https' and empty['request_line'] == ''
    assert from_flow['raw'].startswith('POST /v1/login?next=/§home HTTP/2\r\nContent-Type: application/json\r\nCookie: sid=s3cr3t\r\n\r\n')
    assert from_flow['raw'].endswith('{"user": "bob", "n": 1}') and ':authority' not in from_flow['raw']
    assert (from_flow['scheme'], from_flow['host'], from_flow['port'], from_flow['source_flow_id']) == ('https', 'api.test', 8443, flow_id)
    assert renamed['host'] == 'other.test' and renamed['port'] == 8443 and renamed['name'] == 'Copy'


def test_create_refuses_bad_input(client: TestClient, workspace: dict) -> None:
    """
    Unknown flows are 404; truncated or binary flow bodies, bad hosts,
    timeouts out of range and oversized drafts are 422.
    """

    truncated = seed_flow(client, truncated=True)
    binary = seed_flow(client, body=b'\xff\xfe\x00')

    assert client.post(tabs_url(), json={'flow_id': 999999}).status_code == 404
    assert client.post(tabs_url(), json={'flow_id': truncated}).status_code == 422
    assert client.post(tabs_url(), json={'flow_id': binary}).status_code == 422
    assert client.post(tabs_url(), json={'host': 'a b'}).status_code == 422
    assert client.post(tabs_url(), json={'host': 'evil.test/x'}).status_code == 422
    assert client.post(tabs_url(), json={'settings': {'timeout': 0}}).status_code == 422
    assert client.post(tabs_url(), json={'settings': {'timeout': 301}}).status_code == 422
    assert client.post(tabs_url(), json={'note': 'n' * 4001}).status_code == 422
    assert client.post(tabs_url(), json={'raw': 'x' * 10_000_001}).status_code == 422
    assert client.post(tabs_url(), json={'unknown': 1}).status_code == 422
    assert listing(client) == []


def test_order_reorder_and_move(client: TestClient, workspace: dict) -> None:
    """
    New tabs go last; reorder needs every open id exactly once; PATCH
    position moves one tab and keeps positions dense.
    """

    ids = [create(client, name=f't{index}')['id'] for index in range(4)]

    reordered = client.post(f'{tabs_url()}/reorder', json={'ids': [ids[3], ids[1], ids[0], ids[2]]})
    missing = client.post(f'{tabs_url()}/reorder', json={'ids': ids[:3]})
    repeated = client.post(f'{tabs_url()}/reorder', json={'ids': [ids[0], ids[0], ids[1], ids[2], ids[3]]})

    assert [tab['id'] for tab in reordered.json()] == [ids[3], ids[1], ids[0], ids[2]]
    assert [tab['position'] for tab in reordered.json()] == [0, 1, 2, 3]
    assert missing.status_code == 422 and missing.json()['error']['details']['missing'] == [ids[3]]
    assert repeated.status_code == 422

    moved = patch(client, ids[2], position=0)
    tail = patch(client, ids[3], position=99)
    order = listing(client)

    assert moved['position'] == 0 and tail['position'] == 3
    assert [tab['id'] for tab in order] == [ids[2], ids[1], ids[0], ids[3]]
    assert [tab['position'] for tab in order] == [0, 1, 2, 3]


def test_duplicate_close_reopen_and_delete(client: TestClient, workspace: dict) -> None:
    """
    A copy opens right after its source with the same draft and settings
    and no history; a closed tab leaves the strip for the recently closed
    list and comes back last; delete removes it.
    """

    first = create(client, name='one', raw=raw('/1'), settings={'timeout': 7}, note='n')
    second = create(client, name='two')

    copy = verb(client, first['id'], 'duplicate', status=201)
    strip = [tab['id'] for tab in listing(client)]

    assert copy['name'] == 'one copy' and copy['raw'] == raw('/1') and copy['note'] == 'n'
    assert copy['settings']['timeout'] == 7 and copy['send_count'] == 0
    assert strip == [first['id'], copy['id'], second['id']]

    closed = verb(client, first['id'], 'close')
    again = verb(client, first['id'], 'close')
    open_tabs = listing(client)
    recent = listing(client, closed='true')

    assert closed['closed_at'] is not None and again['closed_at'] == closed['closed_at']
    assert [tab['id'] for tab in open_tabs] == [copy['id'], second['id']] and [tab['position'] for tab in open_tabs] == [0, 1]
    assert [tab['id'] for tab in recent] == [first['id']]
    assert patch(client, first['id'], status=409, position=0)['error']['code'] == 'invalid_state'

    reopened = verb(client, first['id'], 'reopen')

    assert reopened['closed_at'] is None and reopened['position'] == 2
    assert listing(client, closed='true') == []

    assert client.delete(f'{tabs_url()}/{copy["id"]}').status_code == 204
    assert client.get(f'{tabs_url()}/{copy["id"]}').status_code == 404
    assert [tab['position'] for tab in listing(client)] == [0, 1]


def test_open_and_closed_tab_bounds(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Past the open-tab bound, create, duplicate and reopen are refused;
    past the closed-tab bound, the oldest closed tabs are deleted.
    """

    monkeypatch.setattr(tab_service, 'MAX_OPEN_TABS', 2)
    monkeypatch.setattr(tab_layout, 'MAX_CLOSED_TABS', 2)

    first = create(client)
    second = create(client)

    assert create(client, status=422)['error']['details'] == {'limit': 2}
    assert verb(client, first['id'], 'duplicate', status=422)['error']['code'] == 'invalid_value'

    verb(client, first['id'], 'close')
    third = create(client)

    assert verb(client, first['id'], 'reopen', status=422)['error']['code'] == 'invalid_value'

    verb(client, second['id'], 'close')
    verb(client, third['id'], 'close')
    fourth = create(client)
    dropped = verb(client, fourth['id'], 'close')

    recent = [tab['id'] for tab in listing(client, closed='true')]

    assert dropped['closed_at'] is not None
    assert recent == [fourth['id'], third['id']]
    assert client.get(f'{tabs_url()}/{first["id"]}').status_code == 404
    assert len(listing(client, closed='true', limit=1)) == 1
