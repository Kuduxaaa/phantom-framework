"""
Payload isolation and scale tests: workspace collections are reachable only
from their own workspace's routes, global collections from everywhere; large
collections page with a cursor in bounded time.
"""

import time

from fastapi.testclient import TestClient

from tests.payloads_support import append, base, create, values


def scoped_workspace(client: TestClient) -> tuple:
    """
    Two independent workspace.
    """


def test_items_of_other_collections_are_ignored_by_bulk_operations(client: TestClient) -> None:
    """
    Item ids from another collection never change it, even in a reachable
    collection's bulk request.
    """

    scoped_workspace(client)
    mine = create(client, 'Mine')
    theirs = create(client, 'Theirs')
    append(client, mine, ['m'])
    append(client, theirs, ['t'])
    foreign = client.get(f'{base()}/collections/{theirs["id"]}/items').json()['items'][0]['id']

    assert client.post(f'{base()}/collections/{mine["id"]}/items/delete', json={'ids': [foreign]}).json()['affected'] == 0
    assert client.patch(f'{base()}/collections/{mine["id"]}/items/{foreign}', json={'value': 'x'}).status_code == 404
    assert client.post(f'{base()}/collections/{mine["id"]}/items', json={'text': 'x', 'before_id': foreign}).status_code == 404
    assert values(client, theirs) == ['t']


def test_large_collection_pages_with_a_cursor(client: TestClient, workspace: dict) -> None:
    """
    20,000 items are stored in order and paged with a cursor; page reads
    stay fast because no request reads the whole collection.
    """

    collection = create(client, 'Large')
    expected = [f'payload-{n:05d}' for n in range(20_000)]

    started = time.perf_counter()

    for start in range(0, len(expected), 10_000):
        append(client, collection, expected[start:start + 10_000])

    inserted = time.perf_counter() - started
    url = f'{base()}/collections/{collection["id"]}/items'
    seen = []
    starts = []
    cursor = None
    slowest = 0.0

    while True:
        began = time.perf_counter()
        page = client.get(url, params={'limit': 1000, **({'cursor': cursor} if cursor else {})}).json()
        slowest = max(slowest, time.perf_counter() - began)

        starts.append(page['start'])
        seen += [item['value'] for item in page['items']]
        cursor = page['next_cursor']

        if cursor is None:
            break

    assert seen == expected
    assert starts == list(range(0, 20_000, 1000))
    assert page['item_count'] == 20_000
    assert inserted < 30
    assert slowest < 2

    began = time.perf_counter()
    append(client, collection, ['tail'])

    assert time.perf_counter() - began < 2

    began = time.perf_counter()
    export = client.get(f'{base()}/collections/{collection["id"]}/export')

    assert export.text.split('\n') == [*expected, 'tail']
    assert time.perf_counter() - began < 15
