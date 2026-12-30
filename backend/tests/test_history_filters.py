"""
Server-side history filter tests: repeated host, method and status class
filters, tags (any of), bookmarks, saved views combined with request
filters, and keyset pagination that stays exact under every filter.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient
from sqlalchemy import event

from tests.annotations_support import annotate, flow_ids, seed_flows, tag, workspace_url


ROWS: List[Dict[str, Any]] = [
    {'method': 'GET',    'host': 'app.test', 'path': '/',        'status_code': 200, 'in_scope': True},
    {'method': 'POST',   'host': 'app.test', 'path': '/login',   'status_code': 302, 'in_scope': True},
    {'method': 'POST',   'host': 'api.test', 'path': '/v1/user', 'status_code': 403, 'in_scope': True},
    {'method': 'DELETE', 'host': 'api.test', 'path': '/v1/user', 'status_code': 500, 'in_scope': True},
    {'method': 'GET',    'host': 'cdn.test', 'path': '/app.js',  'status_code': 404, 'in_scope': False},
    {'method': 'PUT',    'host': 'api.test', 'path': '/v1/team', 'status_code': None, 'in_scope': True},
]


def seeded(client: TestClient, ) -> List[int]:
    """
    The fixture history; ids ascending in ROWS order.
    """

    return seed_flows(client, ROWS)


def test_repeated_filters_are_alternatives(client: TestClient, workspace: dict) -> None:
    """
    Repeated `host`, `method` and `status_class` match any value; different
    filters must all hold. Single values keep working.
    """

    ids = seeded(client)

    def pick(*indexes: int) -> List[int]:
        """
        The flows of ROWS at these indexes, newest first.
        """

        return sorted((ids[index] for index in indexes), reverse=True)

    assert flow_ids(client, {'method': ['post', 'DELETE']}) == pick(1, 2, 3)
    assert flow_ids(client, {'host': ['API.test', 'cdn.test']}) == pick(2, 3, 4, 5)
    assert flow_ids(client, {'status_class': [4, 5]}) == pick(2, 3, 4)
    assert flow_ids(client, {'status_class': 3}) == pick(1)
    assert flow_ids(client, {'host': 'api.test', 'method': ['POST', 'PUT'], 'in_scope': 'true'}) == pick(2, 5)
    assert flow_ids(client, {'search': 'v1/u', 'status_class': [5]}) == pick(3)
    assert client.get(f'{workspace_url()}/flows', params={'status_class': [4, 6]}).status_code == 422
    assert client.get(f'{workspace_url()}/flows', params={'method': 'G3T'}).status_code == 422


def test_tag_and_bookmark_filters(client: TestClient, workspace: dict) -> None:
    """
    Repeated `tag` matches flows with any of the tags; `bookmarked=true`
    only starred flows, `false` the others; both combine with the rest.
    """

    ids = seeded(client)
    auth = tag(client, 'auth')
    idor = tag(client, 'idor')
    unused = tag(client, 'unused')

    annotate(client, 'flow', ids[1], tag_ids=[auth['id']], bookmarked=True)
    annotate(client, 'flow', ids[2], tag_ids=[idor['id']])
    annotate(client, 'flow', ids[3], tag_ids=[auth['id'], idor['id']])
    annotate(client, 'flow', ids[4], note='only a note')

    assert flow_ids(client, {'tag': auth['id']}) == [ids[3], ids[1]]
    assert flow_ids(client, {'tag': [auth['id'], idor['id']]}) == [ids[3], ids[2], ids[1]]
    assert flow_ids(client, {'tag': unused['id']}) == []
    assert flow_ids(client, {'bookmarked': 'true'}) == [ids[1]]
    assert flow_ids(client, {'bookmarked': 'false'}) == [ids[5], ids[4], ids[3], ids[2], ids[0]]
    assert flow_ids(client, {'tag': idor['id'], 'method': 'DELETE'}) == [ids[3]]


def test_saved_view_is_evaluated_on_the_server(client: TestClient, workspace: dict) -> None:
    """
    `view_id` applies the view's whole query; request filters narrow it
    further; a missing view is 404.
    """

    ids = seeded(client)
    auth = tag(client, 'auth')

    annotate(client, 'flow', ids[2], tag_ids=[auth['id']], bookmarked=True)
    annotate(client, 'flow', ids[3], tag_ids=[auth['id']], bookmarked=True)
    annotate(client, 'flow', ids[1], tag_ids=[auth['id']])

    query = {'v': 1, 'methods': ['POST', 'DELETE'], 'hosts': ['api.test', 'app.test'], 'status_classes': [3, 4, 5],
             'in_scope': True, 'search': '/', 'tag_ids': [auth['id']], 'bookmarked': True}
    view = client.post(f'{workspace_url()}/views', json={'name': 'Starred auth errors', 'query': query}).json()

    assert flow_ids(client, {'view_id': view['id']}) == [ids[3], ids[2]]
    assert flow_ids(client, {'view_id': view['id'], 'method': 'POST'}) == [ids[2]]
    assert flow_ids(client, {'view_id': view['id'], 'host': 'app.test'}) == []
    assert client.get(f'{workspace_url()}/flows', params={'view_id': 999999}).status_code == 404


def test_keyset_pagination_is_exact_under_filters(client: TestClient, workspace: dict) -> None:
    """
    Paging a filtered history with `before_id` returns every match once,
    newest first, for request filters, tags and a saved view alike.
    """

    rows = [{'method': 'POST' if index % 3 == 0 else 'GET', 'path': f'/p/{index}'} for index in range(90)]
    ids = seed_flows(client, rows)
    hot = tag(client, 'hot')
    tagged = [flow_id for index, flow_id in enumerate(ids) if index % 4 == 0]

    response = client.post(
        f'{workspace_url()}/annotations/batch',
        json  = {'kind': 'flow', 'ids': tagged, 'add_tag_ids': [hot['id']]},
    )

    assert response.status_code == 200

    view = client.post(f'{workspace_url()}/views', json={'name': 'Hot posts', 'query': {'v': 1, 'methods': ['POST'], 'tag_ids': [hot['id']]}}).json()

    cases = [
        ({'method': 'POST'}, [flow_id for index, flow_id in enumerate(ids) if index % 3 == 0]),
        ({'tag': hot['id']}, tagged),
        ({'view_id': view['id']}, [flow_id for index, flow_id in enumerate(ids) if index % 12 == 0]),
    ]

    for params, expected in cases:
        found: List[int] = []
        cursor = None

        while True:
            page = flow_ids(client, {**params, 'limit': 7, **({'before_id': cursor} if cursor else {})})
            found += page

            if len(page) < 7:
                break

            cursor = page[-1]

        assert found == sorted(expected, reverse=True), params


def test_a_page_of_history_reads_no_bodies(client: TestClient, workspace: dict) -> None:
    """
    Bodies may be megabytes each and the list shows none of them.
    """

    seed_flows(client, [{**row, 'response_body': b'B' * 1000} for row in ROWS])
    engine = client.app.state.container.session_factory.kw['bind'].sync_engine
    statements: List[str] = []

    def record(_connection, _cursor, statement, *_rest) -> None:
        statements.append(statement)

    event.listen(engine, 'before_cursor_execute', record)

    try:
        for query in ({}, {'sort': 'host'}):
            assert len(flow_ids(client, query)) == len(ROWS)

    finally:
        event.remove(engine, 'before_cursor_execute', record)

    assert any('proxy_flows' in statement for statement in statements)
    assert not any('flow_blobs' in statement for statement in statements)
