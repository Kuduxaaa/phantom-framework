"""
Server-side sorting of HTTP history: by status, size, duration, host or
method in either direction, ties broken by id, missing values sorting as
0, keyset pages that together list every flow exactly once (also under a
filter), and malformed cursors refused.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, workspace_url


ROWS = [
    {'host': 'b.test', 'method': 'GET',    'status_code': 200,  'response_size': 50,  'duration_ms': 30},
    {'host': 'a.test', 'method': 'POST',   'status_code': 404,  'response_size': 10,  'duration_ms': None},
    {'host': 'c.test', 'method': 'GET',    'status_code': None, 'response_size': 50,  'duration_ms': 5},
    {'host': 'a.test', 'method': 'DELETE', 'status_code': 200,  'response_size': 900, 'duration_ms': 30},
    {'host': 'b.test', 'method': 'GET',    'status_code': 500,  'response_size': 0,   'duration_ms': 12},
]

FIELDS = {'status': 'status_code', 'size': 'response_size', 'duration': 'duration_ms', 'host': 'host', 'method': 'method'}


def page(client: TestClient, **params: Any) -> List[Dict[str, Any]]:
    response = client.get(f'{workspace_url()}/flows', params=params)

    assert response.status_code == 200, response.text

    return response.json()


def walk(client: TestClient, sort: str, order: str, **params: Any) -> List[Dict[str, Any]]:
    """
    Every page of a sorted listing, two rows at a time.
    """

    rows: List[Dict[str, Any]] = []
    cursor: Dict[str, Any] = {}

    while True:
        batch = page(client, sort=sort, order=order, limit=2, **params, **cursor)
        rows.extend(batch)

        if len(batch) < 2:
            return rows

        last = batch[-1]
        cursor = {'before_id': last['id'], 'sort_value': str(last[FIELDS[sort]] or 0) if sort not in ('host', 'method') else last[FIELDS[sort]]}


def expected(ids: List[int], sort: str, descending: bool) -> List[int]:
    def key(index: int):
        value = ROWS[index][FIELDS[sort]]

        return (value if value is not None else 0, ids[index])

    return [ids[index] for index in sorted(range(len(ROWS)), key=key, reverse=descending)]


def test_every_sort_lists_each_flow_once_in_order(client: TestClient, workspace: dict) -> None:
    ids = seed_flows(client, ROWS)

    for sort in FIELDS:
        for order in ('asc', 'desc'):
            listed = [row['id'] for row in walk(client, sort, order)]

            assert listed == expected(ids, sort, order == 'desc'), (sort, order)


def test_sorted_pages_respect_filters_and_the_id_order_runs_both_ways(client: TestClient, workspace: dict) -> None:
    ids = seed_flows(client, ROWS)

    assert [row['id'] for row in walk(client, 'size', 'desc', method='GET')] == [ids[2], ids[0], ids[4]]
    assert [row['id'] for row in page(client, sort='id', order='asc')] == ids
    assert [row['id'] for row in page(client, sort='id', order='asc', before_id=ids[1])] == ids[2:]


def test_malformed_sort_cursors_are_refused(client: TestClient, workspace: dict) -> None:
    ids = seed_flows(client, ROWS[:1])
    url = f'{workspace_url()}/flows'

    assert client.get(url, params={'sort': 'size', 'before_id': ids[0]}).json()['error']['code'] == 'invalid_value'
    assert client.get(url, params={'sort': 'size', 'before_id': ids[0], 'sort_value': 'big'}).json()['error']['code'] == 'invalid_value'
    assert client.get(url, params={'sort': 'path'}).status_code == 422
