"""
Payload collection REST tests: lifecycle, metadata, append with
provenance, batch edits, bulk deletion, normalisation, events.
"""

from fastapi.testclient import TestClient

from app.core.payloads.limits import MAX_ITEM_LENGTH
from tests.payloads_support import append, base, create, events, seed_flow, values


def test_collection_lifecycle_and_metadata(client: TestClient, workspace: dict) -> None:
    """
    Create, list, rename, tag, categorise and delete a collection;
    names are unique, case-insensitively.
    """

    prefix = base()
    created = create(client, 'XSS polyglots', description='Reflected contexts', category=' XSS ', tags=['Reflected', 'dom', 'reflected'])

    assert created['category'] == 'xss'
    assert created['tags'] == ['reflected', 'dom']
    assert created['actor'] == 'user' and created['origin'] == 'manual'
    assert created['item_count'] == 0 and len(created['uid']) == 32
    assert created['created_at']

    assert client.post(f'{prefix}/collections', json={'name': 'xss POLYGLOTS'}).status_code == 409
    assert client.post(f'{prefix}/collections', json={'name': 'x', 'tags': ['bad tag']}).status_code == 422

    renamed = client.patch(f'{prefix}/collections/{created["id"]}', json={'name': 'XSS', 'tags': ['dom'], 'category': None}).json()

    assert renamed['name'] == 'XSS' and renamed['tags'] == ['dom'] and renamed['category'] is None
    assert renamed['description'] == 'Reflected contexts'
    assert renamed['updated_at']

    create(client, 'SQLi', category='sqli', tags=['blind'])

    assert [item['name'] for item in client.get(f'{prefix}/collections').json()] == ['SQLi', 'XSS']
    assert [item['name'] for item in client.get(f'{prefix}/collections', params={'search': 'refl'}).json()] == ['XSS']
    assert [item['name'] for item in client.get(f'{prefix}/collections', params={'category': 'sqli'}).json()] == ['SQLi']
    assert [item['name'] for item in client.get(f'{prefix}/collections', params={'tag': 'blind'}).json()] == ['SQLi']

    categories = client.get(f'{prefix}/categories').json()

    assert 'wordlist' in categories['suggested'] and categories['in_use'] == ['sqli']

    assert client.delete(f'{prefix}/collections/{created["id"]}').status_code == 204
    assert client.get(f'{prefix}/collections/{created["id"]}').status_code == 404


def test_append_preserves_values_order_and_records_provenance(client: TestClient, workspace: dict) -> None:
    """
    Values are stored exactly; a selection from a flow records workspace, flow
    and part; insertion before an item keeps the rest of the order.
    """

    prefix = base()
    collection = create(client, 'Mixed')
    changed = append(client, collection, ['  spaced  ', '', 'a\r\nb', 'dup', 'dup'], source={'kind': 'clipboard'})

    assert changed['affected'] == 5
    assert changed['collection']['item_count'] == 5
    assert changed['collection']['total_bytes'] == len('  spaced  a\r\nbdupdup')

    flow_id = seed_flow(client)
    selection = client.post(f'{prefix}/collections/{collection["id"]}/items', json={
        'text':   ' s3cr3t-session-value',
        'source': {'kind': 'flow', 'id': flow_id, 'part': 'request_headers'},
    })

    assert selection.status_code == 201, selection.text

    page = client.get(f'{prefix}/collections/{collection["id"]}/items').json()
    first, last = page['items'][0], page['items'][-1]

    assert [item['value'] for item in page['items']] == ['  spaced  ', '', 'a\r\nb', 'dup', 'dup', ' s3cr3t-session-value']
    assert first['source'] == {'kind': 'clipboard', 'ref': None, 'flow_id': None, 'part': None}
    assert last['source'] == {'kind': 'flow', 'ref': None, 'flow_id': flow_id, 'part': 'request_headers'}
    assert last['actor'] == 'user' and last['created_at']

    third = page['items'][2]['id']

    append(client, collection, ['X', 'Y'], before_id=third)

    assert values(client, collection)[:5] == ['  spaced  ', '', 'X', 'Y', 'a\r\nb']


def test_insertion_shifts_the_tail_when_the_gap_is_exhausted(client: TestClient, workspace: dict) -> None:
    """
    Repeated insertion at the same place eventually exhausts the gap; the
    tail moves down and every earlier order is preserved.
    """

    collection = create(client, 'Gaps')
    append(client, collection, ['first', 'last'])
    anchor = client.get(f'{base()}/collections/{collection["id"]}/items').json()['items'][1]['id']

    for step in range(12):
        append(client, collection, [f'i{step}'], before_id=anchor)

    append(client, collection, [f'bulk{n}' for n in range(3000)], before_id=anchor)

    stored = values(client, collection)

    assert stored[0] == 'first' and stored[-1] == 'last'
    assert stored[1:13] == [f'i{n}' for n in range(12)]
    assert stored[13:-1] == [f'bulk{n}' for n in range(3000)]


def test_flow_source_must_exist(client: TestClient, workspace: dict) -> None:
    """
    A flow source must be a stored flow, and only flows carry an id.
    """

    collection = create(client, 'Sel')
    url = f'{base()}/collections/{collection["id"]}/items'

    response = client.post(url, json={'text': 'x', 'source': {'kind': 'flow', 'id': 999_999}})

    assert response.status_code == 404
    assert client.post(url, json={'text': 'x', 'source': {'kind': 'flow'}}).status_code == 422
    assert client.post(url, json={'text': 'x', 'source': {'kind': 'manual', 'id': 3}}).status_code == 422
    assert client.post(url, json={'text': 'x', 'items': ['y']}).status_code == 422


def test_item_limits_are_enforced(client: TestClient, workspace: dict) -> None:
    """
    Over-long items are refused with their index, and nothing is stored.
    """

    collection = create(client, 'Limits')
    url = f'{base()}/collections/{collection["id"]}/items'
    response = client.post(url, json={'items': ['ok', 'x' * (MAX_ITEM_LENGTH + 1)]})

    assert response.status_code == 422
    assert response.json()['error']['details']['index'] == 1
    assert client.get(f'{base()}/collections/{collection["id"]}').json()['item_count'] == 0
    assert client.post(url, json={'items': ['x'] * 10_001}).status_code == 422


def test_batch_edit_bulk_delete_and_single_item_routes(client: TestClient, workspace: dict) -> None:
    """
    Batch edits are all-or-nothing; deletion works by ids, index ranges and
    all; totals follow every change.
    """

    prefix = base()
    collection = create(client, 'Bulk')
    append(client, collection, [f'v{n}' for n in range(10)])
    items = client.get(f'{prefix}/collections/{collection["id"]}/items').json()['items']
    url = f'{prefix}/collections/{collection["id"]}/items'

    edited = client.patch(url, json={'items': [{'id': items[0]['id'], 'value': ' new zero '}, {'id': items[1]['id'], 'value': ''}]})

    assert edited.json()['affected'] == 2

    missing = client.patch(url, json={'items': [{'id': items[2]['id'], 'value': 'changed'}, {'id': 999_999, 'value': 'x'}]})

    assert missing.status_code == 404
    assert values(client, collection)[:3] == [' new zero ', '', 'v2']

    single = client.patch(f'{url}/{items[3]["id"]}', json={'value': '\tthree'})

    assert single.json()['value'] == '\tthree' and single.json()['updated_at']

    deleted = client.post(f'{url}/delete', json={'ids': [items[4]['id'], 999_999], 'ranges': [{'start': 0, 'end': 2}]}).json()

    assert deleted['affected'] == 3
    assert values(client, collection) == ['v2', '\tthree', 'v5', 'v6', 'v7', 'v8', 'v9']
    assert deleted['collection']['total_bytes'] == sum(len(value) for value in ['v2', '\tthree', 'v5', 'v6', 'v7', 'v8', 'v9'])

    assert client.delete(f'{url}/{items[9]["id"]}').status_code == 204
    assert client.delete(f'{url}/{items[9]["id"]}').status_code == 404
    assert client.post(f'{url}/delete', json={}).status_code == 422

    cleared = client.post(f'{url}/delete', json={'all': True}).json()

    assert cleared['affected'] == 6
    assert cleared['collection']['item_count'] == 0 and cleared['collection']['total_bytes'] == 0


def test_normalize_is_explicit_and_keeps_order(client: TestClient, workspace: dict) -> None:
    """
    Normalisation trims, drops empties and dedupes only when asked, keeps
    the first occurrence, and can be limited to a selection.
    """

    prefix = base()
    collection = create(client, 'Norm')
    append(client, collection, [' a', 'b', '', 'a', ' b ', '  ', 'c'])
    url = f'{prefix}/collections/{collection["id"]}/items/normalize'

    assert client.post(url, json={}).status_code == 422

    selected = client.post(url, json={'trim': True, 'selection': {'ranges': [{'start': 0, 'end': 1}]}}).json()

    assert selected['affected'] == 1
    assert values(client, collection) == ['a', 'b', '', 'a', ' b ', '  ', 'c']

    result = client.post(url, json={'trim': True, 'drop_empty': True, 'dedupe': True}).json()

    assert values(client, collection) == ['a', 'b', 'c']
    assert result['collection']['item_count'] == 3 and result['collection']['total_bytes'] == 3


def test_duplicate_and_archive(client: TestClient, workspace: dict) -> None:
    """
    A duplicate copies items with provenance ; an
    archived collection is hidden by default and read-only until restored.
    """

    prefix = base()
    original = create(client, 'Users', tags=['auth'], category='usernames')
    append(client, original, ['admin', 'root'], source={'kind': 'clipboard'})

    copy = client.post(f'{prefix}/collections/{original["id"]}/duplicate', json={}).json()
    second = client.post(f'{prefix}/collections/{original["id"]}/duplicate', json={}).json()

    assert copy['name'] == 'Users (copy)' and second['name'] == 'Users (copy 2)'
    assert copy['origin'] == 'duplicate' and copy['source_ref'] == original['uid']
    assert copy['item_count'] == 2 and copy['tags'] == ['auth']
    assert values(client, copy) == ['admin', 'root']

    page = client.get(f'{prefix}/collections/{copy["id"]}/items').json()

    assert page['items'][0]['source']['kind'] == 'clipboard'

    archived = client.post(f'{prefix}/collections/{original["id"]}/archive').json()

    assert archived['archived'] is True and archived['archived_at']
    assert original['id'] not in [item['id'] for item in client.get(f'{prefix}/collections').json()]
    assert [item['id'] for item in client.get(f'{prefix}/collections', params={'archived': 'only'}).json()] == [original['id']]

    refused = client.post(f'{prefix}/collections/{original["id"]}/items', json={'text': 'x'})

    assert refused.status_code == 409 and refused.json()['error']['code'] == 'invalid_state'
    assert values(client, original) == ['admin', 'root']

    restored = client.post(f'{prefix}/collections/{original["id"]}/restore').json()

    assert restored['archived'] is False
    assert client.post(f'{prefix}/collections/{original["id"]}/items', json={'text': 'x'}).status_code == 201


def test_changes_are_announced(client: TestClient, workspace: dict) -> None:
    """
    Collection and item changes reach the event bus; events
    never carry item values.
    """

    subscription = client.app.state.container.bus.subscribe()
    owned = create(client, 'Owned')
    shared = create(client, 'Shared')

    append(client, owned, ['secret-value'])
    append(client, shared, ['x'])
    client.delete(f'{base()}/collections/{owned["id"]}')

    seen = [event for event in events(client, subscription) if event['type'].startswith('payload.')]
    subscription.close()

    collection_events = [(event['data']['action'],) for event in seen if event['type'] == 'payload.collection.updated']
    item_events = [event for event in seen if event['type'] == 'payload.items.updated']

    assert collection_events == [('created',), ('created',), ('deleted',)]
    assert [(event['data']['action'], event['data']['item_count']) for event in item_events] == [
        ('appended', 1),
        ('appended', 1),
    ]
    assert 'secret-value' not in str(seen)
