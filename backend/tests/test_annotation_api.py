"""
Annotation API tests: upsert semantics (omitted fields unchanged, empty
annotation deleted), every object kind, limits, batch reads, the flow
summary and detail fields, actor and events.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import annotate, finding, seed_flows, tag, target, workspace_url
from tests.payloads_support import events


def test_upsert_changes_only_sent_fields_and_deletes_empty(client: TestClient, workspace: dict) -> None:
    """
    PUT creates the annotation, changes only what is sent, records the
    user as actor, and deletes the annotation when nothing is left.
    """

    base = workspace_url()
    auth = tag(client, 'auth')
    flow_id = seed_flows(client, [{}])[0]
    url = f'{base}/annotations/flow/{flow_id}'

    empty = client.get(url).json()

    assert empty == {
        'id': None, 'object_kind': 'flow', 'object_id': flow_id, 'bookmarked': False,
        'note': None, 'tag_ids': [], 'actor': None, 'created_at': None, 'updated_at': None,
    }

    created = annotate(client, 'flow', flow_id, bookmarked=True)

    assert created['id'] is not None and created['bookmarked'] is True and created['actor'] == 'user'
    assert created['created_at'] and created['updated_at']

    noted = annotate(client, 'flow', flow_id, note='  **session fixation?**  ', tag_ids=[auth['id'], auth['id']])

    assert noted['bookmarked'] is True and noted['note'] == '**session fixation?**' and noted['tag_ids'] == [auth['id']]
    assert noted['id'] == created['id']

    kept = annotate(client, 'flow', flow_id, bookmarked=None)

    assert kept['bookmarked'] is True and kept['note'] and kept['tag_ids'] == [auth['id']]

    cleared = annotate(client, 'flow', flow_id, bookmarked=False, note='', tag_ids=[])

    assert cleared['id'] is None and cleared['bookmarked'] is False
    assert client.get(f'{base}/annotations').json() == []

    assert annotate(client, 'flow', flow_id, note='x', tag_ids=None)['tag_ids'] == []
    assert annotate(client, 'flow', flow_id, note=None)['id'] is None


def test_targets_and_findings_are_annotatable(client: TestClient, workspace: dict) -> None:
    """
    The same mechanism annotates targets and findings; one tag joins a
    flow, a target and a finding, and the tag filter finds all three.
    """

    base = workspace_url()
    thread = tag(client, 'login-flow')
    host = target(client, '127.0.0.1')
    issue = finding(client, host['id'])
    flow_id = seed_flows(client, [{}])[0]

    annotate(client, 'target', host['id'], tag_ids=[thread['id']], note='staging box')
    annotate(client, 'finding', issue['id'], tag_ids=[thread['id']], bookmarked=True)
    annotate(client, 'flow', flow_id, tag_ids=[thread['id']])

    joined = client.get(f'{base}/annotations', params={'tag': thread['id']}).json()

    assert sorted((item['object_kind'], item['object_id']) for item in joined) == sorted([
        ('target', host['id']), ('finding', issue['id']), ('flow', flow_id),
    ])

    assert client.get(f'{base}/annotations/target/{host["id"]}').json()['note'] == 'staging box'
    assert [item['object_id'] for item in client.get(f'{base}/annotations', params={'bookmarked': 'true'}).json()] == [issue['id']]
    assert client.get(f'{base}/tags').json()[0]['count'] == 3


def test_missing_objects_unknown_kinds_and_limits(client: TestClient, workspace: dict) -> None:
    """
    Missing objects are 404, unknown kinds and oversized notes or tag
    lists 422, unknown tags 422 with their ids.
    """

    base = workspace_url()
    flow_id = seed_flows(client, [{}])[0]

    assert client.put(f'{base}/annotations/flow/999999', json={'bookmarked': True}).status_code == 404
    assert client.put(f'{base}/annotations/target/{flow_id}', json={'bookmarked': True}).status_code == 404
    assert client.put(f'{base}/annotations/scan/{flow_id}', json={'bookmarked': True}).status_code == 422
    assert client.put(f'{base}/annotations/flow/{flow_id}', json={'note': 'x' * 4001}).status_code == 422
    assert client.put(f'{base}/annotations/flow/{flow_id}', json={'tag_ids': list(range(1, 34))}).status_code == 422
    assert client.put(f'{base}/annotations/flow/{flow_id}', json={'color': 'red'}).status_code == 422
    assert client.put(f'{base}/annotations/flow/{flow_id}', json={'note': 'x' * 4000}).json()['note'] == 'x' * 4000

    unknown = client.put(f'{base}/annotations/flow/{flow_id}', json={'tag_ids': [424242]})

    assert unknown.status_code == 422
    assert unknown.json()['error']['details'] == {'field': 'tag_ids', 'tag_ids': [424242]}
    assert client.get(f'{base}/annotations', params={'ids': [flow_id]}).status_code == 422


def test_batch_read_for_table_rows(client: TestClient, workspace: dict) -> None:
    """
    `kind` + repeated `ids` returns the annotations of those rows only;
    rows without one are left out.
    """

    base = workspace_url()
    first, second, third = seed_flows(client, [{}, {}, {}])

    annotate(client, 'flow', first, bookmarked=True)
    annotate(client, 'flow', third, note='n')

    rows = client.get(f'{base}/annotations', params={'kind': 'flow', 'ids': [first, second]}).json()

    assert [item['object_id'] for item in rows] == [first]

    page = client.get(f'{base}/annotations', params={'kind': 'flow', 'limit': 1}).json()
    rest = client.get(f'{base}/annotations', params={'kind': 'flow', 'before_id': page[0]['id']}).json()

    assert [item['object_id'] for item in page + rest] == [third, first]


def test_flow_summaries_and_detail_carry_marks(client: TestClient, workspace: dict) -> None:
    """
    History rows carry `bookmarked` and `tag_ids`; the flow detail adds
    the note. Flows without annotation read as not bookmarked, no tags.
    """

    base = workspace_url()
    auth = tag(client, 'auth')
    plain, marked = seed_flows(client, [{}, {}])

    annotate(client, 'flow', marked, bookmarked=True, tag_ids=[auth['id']], note='look here')

    rows = {row['id']: row for row in client.get(f'{base}/flows').json()}

    assert rows[marked]['bookmarked'] is True and rows[marked]['tag_ids'] == [auth['id']]
    assert rows[plain]['bookmarked'] is False and rows[plain]['tag_ids'] == []
    assert 'note' not in rows[marked]

    detail = client.get(f'{base}/flows/{marked}').json()

    assert detail['note'] == 'look here' and detail['bookmarked'] is True and detail['tag_ids'] == [auth['id']]
    assert client.get(f'{base}/flows/{plain}').json()['note'] is None


def test_annotation_events_carry_state_without_note_text(client: TestClient, workspace: dict) -> None:
    """
    `annotation.updated` carries kind, ids and each object's bookmark,
    tags and `has_note`; never the note text.
    """

    auth = tag(client, 'auth')
    flow_id = seed_flows(client, [{}])[0]
    subscription = client.app.state.container.bus.subscribe()

    annotate(client, 'flow', flow_id, bookmarked=True, note='token abc', tag_ids=[auth['id']])
    annotate(client, 'flow', flow_id, bookmarked=False, note='', tag_ids=[])

    seen = [event for event in events(client, subscription) if event['type'] == 'annotation.updated']
    subscription.close()

    assert len(seen) == 2
    assert seen[0]['data']['kind'] == 'flow' and seen[0]['data']['ids'] == [flow_id]

    first = seen[0]['data']['annotations'][0]

    assert first['bookmarked'] is True and first['tag_ids'] == [auth['id']] and first['has_note'] is True
    assert first['actor'] == 'user' and 'note' not in first
    assert 'token abc' not in str(seen)
    assert seen[1]['data']['annotations'][0] == {
        'object_id': flow_id, 'bookmarked': False, 'tag_ids': [], 'has_note': False, 'actor': None, 'updated_at': None,
    }
