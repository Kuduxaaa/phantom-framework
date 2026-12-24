"""
Comparisons over REST: the working comparison the interface fills, saved
comparisons and their changes, flows that leave history, option checks,
limits and events.
"""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.core.comparer import limits
from tests.annotations_support import seed_flows, workspace_url
from tests.comparer_support import call, comparisons_url, save, two_flows
from tests.payloads_support import events


def test_working_comparison_is_created_once_and_restored(client: TestClient, workspace: dict) -> None:
    """
    PUT /working creates the working comparison on first use and changes
    it afterwards; GET returns it (null before), and it is not listed.
    """

    left, right = two_flows(client)
    url = f'{comparisons_url()}/working'

    before = call(client, 'GET', url)
    first = call(client, 'PUT', url, left_flow_id=left)
    second = call(client, 'PUT', url, right_flow_id=right, options={'view': 'unified'})
    again = call(client, 'GET', url)
    listed = call(client, 'GET', comparisons_url())

    assert before is None and first['saved'] is False and first['title'] is None
    assert second['id'] == first['id'] and again == second and listed == []
    assert second['left']['status_code'] == 200 and second['right']['method'] == 'POST' and second['right']['request_size'] == 18
    assert second['options']['view'] == 'unified' and second['options']['part'] == 'response'
    assert second['options']['ignored_headers'] == list(limits.DEFAULT_IGNORED)

    cleared = call(client, 'PUT', url, left_flow_id=None)

    assert cleared['left'] is None and cleared['left_flow_id'] is None and cleared['right_flow_id'] == right


def test_saved_comparisons_rename_pin_note_and_delete(client: TestClient, workspace: dict) -> None:
    """
    Saved comparisons are listed pinned first; PATCH renames, pins,
    annotates, re-points and merges options; DELETE removes them.
    """

    left, right = two_flows(client)
    url = comparisons_url()

    first = save(client, title='Login vs denied', left_flow_id=left, right_flow_id=right, note='status flip')
    second = save(client, title='Second')
    pinned = call(client, 'PATCH', f'{url}/{first["id"]}', pinned=True, title='  Renamed  ', options={'ignored_headers': ['X-Trace', 'x-trace']})
    listed = call(client, 'GET', url)

    assert first['saved'] is True and first['note'] == 'status flip' and first['actor'] == 'user'
    assert second['left'] is None and second['right'] is None
    assert pinned['title'] == 'Renamed' and pinned['pinned'] is True
    assert pinned['options']['ignored_headers'] == ['x-trace'] and pinned['options']['view'] == 'split'
    assert [item['id'] for item in listed] == [first['id'], second['id']]

    swapped = call(client, 'PATCH', f'{url}/{first["id"]}', left_flow_id=right, right_flow_id=left, note=None)

    assert swapped['left']['id'] == right and swapped['right']['id'] == left and swapped['note'] is None

    call(client, 'DELETE', f'{url}/{second["id"]}', 204)
    call(client, 'GET', f'{url}/{second["id"]}', 404)

    assert [item['id'] for item in call(client, 'GET', url)] == [first['id']]


def test_deleted_flow_reads_as_missing_and_can_stay_placed(client: TestClient, workspace: dict) -> None:
    """
    A flow deleted from history leaves the comparison intact: the side
    keeps what it was, flagged missing; sending the same id again is
    accepted while a new unknown id is refused.
    """

    left, right = two_flows(client)
    created = save(client, title='Gone', left_flow_id=left, right_flow_id=right)
    url = f'{comparisons_url()}/{created["id"]}'

    call(client, 'DELETE', f'{workspace_url()}/flows/{left}')

    read = call(client, 'GET', url)

    assert read['left']['missing'] is True and read['left']['path'] == '/account' and read['left']['status_code'] == 200
    assert read['right']['missing'] is False

    kept = call(client, 'PATCH', url, left_flow_id=left, right_flow_id=right)
    refused = call(client, 'PATCH', url, 404, left_flow_id=999_999)

    assert kept['left']['missing'] is True and refused['error']['code'] == 'not_found'


def test_reused_flow_id_is_not_taken_for_the_original(client: TestClient, workspace: dict) -> None:
    """
    When a deleted flow's id is given to a newer flow, the side still
    reads as the original, missing, not as the newcomer.
    """

    left, right = two_flows(client)
    created = save(client, title='Reuse', left_flow_id=left, right_flow_id=right)

    call(client, 'DELETE', f'{workspace_url()}/flows/{left}')
    seed_flows(client, [{'id': left, 'path': '/other', 'created_at': datetime(2030, 1, 1, tzinfo=timezone.utc)}])

    read = call(client, 'GET', f'{comparisons_url()}/{created["id"]}')

    assert read['left']['missing'] is True and read['left']['path'] == '/account'


def test_options_and_fields_are_validated(client: TestClient, workspace: dict) -> None:
    """
    Unknown views, parts and option keys, bad header names, long titles
    and notes, flow ids below 1 and a title for the working comparison
    are refused.
    """

    url = comparisons_url()
    working = call(client, 'PUT', f'{url}/working', options={'view': 'bytes'})

    bad = [
        {'title': 'x', 'options': {'view': 'hex'}},
        {'title': 'x', 'options': {'part': 'both'}},
        {'title': 'x', 'options': {'colour': True}},
        {'title': 'x', 'options': {'ignored_headers': ['bad header']}},
        {'title': 'x', 'options': {'ignored_headers': [f'h{index}' for index in range(limits.MAX_IGNORED_HEADERS + 1)]}},
        {'title': 'x' * (limits.MAX_TITLE_CHARS + 1)},
        {'title': '   '},
        {'title': 'x', 'note': 'n' * (limits.MAX_NOTE_CHARS + 1)},
        {'title': 'x', 'left_flow_id': 0},
        {'title': 'x', 'extra': 1},
    ]

    for body in bad:
        call(client, 'POST', url, 422, **body)

    titled = call(client, 'PATCH', f'{url}/{working["id"]}', 409, title='Nope')

    assert working['options']['view'] == 'bytes' and titled['error']['code'] == 'invalid_state'


def test_saved_limit_is_enforced(client: TestClient, workspace: dict, monkeypatch) -> None:
    """
    Past the saved bound a new comparison is refused; the working one is
    not counted.
    """

    monkeypatch.setattr('app.services.comparer.comparison_service.MAX_SAVED', 2)

    save(client, title='one')
    save(client, title='two')
    call(client, 'PUT', f'{comparisons_url()}/working', options={'part': 'request'})

    refused = save(client, 422, title='three')

    assert refused['error']['code'] == 'invalid_value' and refused['error']['details']['limit'] == 2


def test_events_carry_ids_only(client: TestClient, workspace: dict) -> None:
    """
    `comparison.updated` and `comparison.deleted` carry ids, never the
    title or note.
    """

    subscription = client.app.state.container.bus.subscribe()

    created = save(client, title='secret title words', note='secret note words')
    call(client, 'PATCH', f'{comparisons_url()}/{created["id"]}', pinned=True)
    call(client, 'PUT', f'{comparisons_url()}/working', options={'collapse': False})
    call(client, 'DELETE', f'{comparisons_url()}/{created["id"]}', 204)

    seen = [event for event in events(client, subscription) if event['type'].startswith('comparison.')]
    subscription.close()

    assert [(event['type'], event['data'].get('action')) for event in seen] == [
        ('comparison.updated', 'created'),
        ('comparison.updated', 'updated'),
        ('comparison.updated', 'created'),
        ('comparison.deleted', None),
    ]
    assert 'secret' not in str(seen) and seen[-1]['data'] == {'id': created['id'], 'saved': True}
