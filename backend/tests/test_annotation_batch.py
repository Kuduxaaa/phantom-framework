"""
Batch annotation tests: bookmark and tag many objects at once, all or
nothing, with limits, change counts, emptied annotations and one event.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import annotate, count_rows, seed_flows, tag, workspace_url
from tests.payloads_support import events


def batch(client: TestClient, **body):
    """
    Send one batch request.
    """

    return client.post(f'{workspace_url()}/annotations/batch', json=body)


def test_batch_bookmarks_and_tags_many_flows(client: TestClient, workspace: dict) -> None:
    """
    One request bookmarks and tags a selection; existing annotations keep
    their note and other tags; repeating it changes nothing.
    """

    auth = tag(client, 'auth')
    idor = tag(client, 'idor')
    ids = seed_flows(client, [{} for _ in range(5)])

    annotate(client, 'flow', ids[0], note='first', tag_ids=[idor['id']])

    result = batch(client, kind='flow', ids=ids, bookmarked=True, add_tag_ids=[auth['id']])

    assert result.status_code == 200, result.text

    body = result.json()

    assert body['kind'] == 'flow' and body['affected'] == 5
    assert [item['object_id'] for item in body['annotations']] == ids
    assert all(item['bookmarked'] and auth['id'] in item['tag_ids'] for item in body['annotations'])
    assert body['annotations'][0]['note'] == 'first' and body['annotations'][0]['tag_ids'] == sorted([idor['id'], auth['id']])

    again = batch(client, kind='flow', ids=ids, bookmarked=True, add_tag_ids=[auth['id']]).json()

    assert again['affected'] == 0

    rows = client.get(f'{workspace_url()}/flows', params={'bookmarked': 'true', 'tag': auth['id']}).json()

    assert sorted(row['id'] for row in rows) == ids


def test_batch_removal_deletes_emptied_annotations(client: TestClient, workspace: dict) -> None:
    """
    Removing the last tag and the bookmark deletes the annotation; a note
    keeps it alive.
    """

    auth = tag(client, 'auth')
    plain, noted = seed_flows(client, [{}, {}])

    batch(client, kind='flow', ids=[plain, noted], bookmarked=True, add_tag_ids=[auth['id']])
    annotate(client, 'flow', noted, note='keep me')

    body = batch(client, kind='flow', ids=[plain, noted], bookmarked=False, remove_tag_ids=[auth['id']]).json()

    assert body['affected'] == 2
    assert body['annotations'][0]['id'] is None
    assert body['annotations'][1]['note'] == 'keep me' and body['annotations'][1]['tag_ids'] == []
    assert count_rows(client, 'annotations') == 1 and count_rows(client, 'annotation_tags') == 0


def test_batch_is_all_or_nothing(client: TestClient, workspace: dict, monkeypatch) -> None:
    """
    A missing object, a foreign tag or an object that would exceed the tag
    limit refuses the whole batch and changes nothing.
    """

    auth = tag(client, 'auth')
    extra = tag(client, 'extra')
    first, second = seed_flows(client, [{}, {}])

    missing = batch(client, kind='flow', ids=[first, 999999], bookmarked=True)

    assert missing.status_code == 422
    assert missing.json()['error']['details'] == {'field': 'ids', 'missing': [999999]}

    unknown = batch(client, kind='flow', ids=[first], add_tag_ids=[777777])

    assert unknown.status_code == 422 and unknown.json()['error']['details']['field'] == 'add_tag_ids'

    monkeypatch.setattr('app.services.annotations.batch_service.MAX_TAGS_PER_ANNOTATION', 1)
    annotate(client, 'flow', second, tag_ids=[auth['id']])

    over = batch(client, kind='flow', ids=[first, second], bookmarked=True, add_tag_ids=[extra['id']])

    assert over.status_code == 422 and over.json()['error']['details'] == {'object_id': second, 'limit': 1}
    assert count_rows(client, 'annotations') == 1
    assert client.get(f'{workspace_url()}/annotations/flow/{first}').json()['id'] is None


def test_batch_validation(client: TestClient, workspace: dict) -> None:
    """
    A batch must change something, cannot add and remove one tag, and
    holds at most 1,000 ids.
    """

    auth = tag(client, 'auth')
    flow_id = seed_flows(client, [{}])[0]

    assert batch(client, kind='flow', ids=[flow_id]).status_code == 422
    assert batch(client, kind='flow', ids=[], bookmarked=True).status_code == 422
    assert batch(client, kind='flow', ids=list(range(1, 1002)), bookmarked=True).status_code == 422
    assert batch(client, kind='flow', ids=[flow_id], add_tag_ids=[auth['id']], remove_tag_ids=[auth['id']]).status_code == 422
    assert batch(client, kind='scan', ids=[flow_id], bookmarked=True).status_code == 422


def test_batch_of_a_thousand_flows_announces_once(client: TestClient, workspace: dict) -> None:
    """
    The largest batch runs in one request and one event listing the
    changed objects.
    """

    auth = tag(client, 'bulk')
    ids = seed_flows(client, [{} for _ in range(1000)])
    subscription = client.app.state.container.bus.subscribe()

    body = batch(client, kind='flow', ids=ids, add_tag_ids=[auth['id']]).json()

    seen = [event for event in events(client, subscription) if event['type'] == 'annotation.updated']
    subscription.close()

    assert body['affected'] == 1000
    assert len(seen) == 1 and len(seen[0]['data']['ids']) == 1000
    assert client.get(f'{workspace_url()}/tags').json()[0]['count'] == 1000
