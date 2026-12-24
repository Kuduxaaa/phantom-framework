"""
Saved view tests: create, list by module (pinned first), rename, re-query,
layout, pin and delete; versioned query validation (unknown versions and
fields refused, values normalised), foreign tags, limits and events.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import tag, workspace_url
from tests.payloads_support import events


def test_view_lifecycle(client: TestClient, workspace: dict) -> None:
    """
    A view is saved with a normalised query, listed pinned first, changed
    field by field and deleted.
    """

    base = workspace_url()
    auth = tag(client, 'auth')

    created = client.post(f'{base}/views', json={
        'name':    'Auth posts',
        'query':   {'v': 1, 'methods': ['post', 'POST'], 'hosts': ['API.test'], 'tag_ids': [auth['id']], 'search': ''},
        'columns': [{'id': 'method', 'width': 80}, {'id': 'path'}],
    })

    assert created.status_code == 201, created.text

    view = created.json()

    assert view['module'] == 'history' and view['pinned'] is False
    assert view['query'] == {
        'v': 1, 'methods': ['POST'], 'status_classes': [], 'hosts': ['api.test'], 'in_scope': None,
        'search': None, 'tag_ids': [auth['id']], 'bookmarked': None,
    }
    assert view['columns'][0] == {'id': 'method', 'width': 80}

    other = client.post(f'{base}/views', json={'name': 'Bookmarked', 'query': {'v': 1, 'bookmarked': True}, 'pinned': True}).json()

    assert [item['name'] for item in client.get(f'{base}/views', params={'module': 'history'}).json()] == ['Bookmarked', 'Auth posts']

    changed = client.patch(f'{base}/views/{view["id"]}', json={'name': 'Auth', 'pinned': True, 'query': {'v': 1, 'status_classes': [4]}}).json()

    assert changed['name'] == 'Auth' and changed['pinned'] is True and changed['query']['status_classes'] == [4]
    assert changed['columns'] == view['columns']
    assert client.patch(f'{base}/views/{view["id"]}', json={'columns': None}).json()['columns'] is None
    assert client.patch(f'{base}/views/{view["id"]}', json={'name': 'BOOKMARKED'}).status_code == 409
    assert client.post(f'{base}/views', json={'name': 'auth', 'query': {'v': 1}}).status_code == 409

    assert client.delete(f'{base}/views/{other["id"]}').status_code == 204
    assert [item['id'] for item in client.get(f'{base}/views').json()] == [view['id']]
    assert client.delete(f'{base}/views/{other["id"]}').status_code == 404


def test_view_query_is_validated(client: TestClient, workspace: dict) -> None:
    """
    Missing or unknown versions, unknown fields, bad values, foreign tags
    and oversized layouts are refused with field details.
    """

    base = workspace_url()

    def create(query, **fields):
        """
        Try to save a view with this query.
        """

        return client.post(f'{base}/views', json={'name': 'V', 'query': query, **fields})

    unknown = create({'v': 2, 'methods': ['GET']})

    assert unknown.status_code == 422
    assert unknown.json()['error']['details'] == {'field': 'query.v', 'supported': [1]}
    assert create({'methods': ['GET']}).status_code == 422
    assert create({'v': True}).status_code == 422
    assert create({'v': '1'}).status_code == 422

    bad = create({'v': 1, 'status_classes': [9], 'colour': 'red'})
    fields = {item['field'] for item in bad.json()['error']['details']}

    assert bad.status_code == 422 and fields == {'query.status_classes.0', 'query.colour'}
    assert create({'v': 1, 'methods': ['G E T']}).status_code == 422
    assert create({'v': 1, 'hosts': ['h'] * 101}).status_code == 422

    foreign = create({'v': 1, 'tag_ids': [987654]})

    assert foreign.status_code == 422 and foreign.json()['error']['details']['field'] == 'query.tag_ids'
    assert create({'v': 1}, columns={'x': 'y' * 17000}).status_code == 422
    assert create({'v': 1}, module='scans').status_code == 422
    assert client.post(f'{base}/views', json={'name': 'a,b', 'query': {'v': 1}}).status_code == 422
    assert client.get(f'{base}/views').json() == []

    view = create({'v': 1}).json()

    assert client.patch(f'{base}/views/{view["id"]}', json={'query': {'v': 3}}).status_code == 422
    assert client.get(f'{base}/views').json()[0]['query']['v'] == 1


def test_view_limit_per_module(client: TestClient, workspace: dict, monkeypatch) -> None:
    """
    A workspace holds at most MAX_VIEWS_PER_MODULE views per module.
    """

    monkeypatch.setattr('app.services.annotations.view_service.MAX_VIEWS_PER_MODULE', 2)

    base = workspace_url()

    for name in ('one', 'two'):
        assert client.post(f'{base}/views', json={'name': name, 'query': {'v': 1}}).status_code == 201

    response = client.post(f'{base}/views', json={'name': 'three', 'query': {'v': 1}})

    assert response.status_code == 422 and response.json()['error']['details'] == {'limit': 2}


def test_view_events(client: TestClient, workspace: dict) -> None:
    """
    Saving, changing and deleting a view announce `view.updated`.
    """

    base = workspace_url()
    subscription = client.app.state.container.bus.subscribe()

    view = client.post(f'{base}/views', json={'name': 'V', 'query': {'v': 1}}).json()
    client.patch(f'{base}/views/{view["id"]}', json={'pinned': True})
    client.delete(f'{base}/views/{view["id"]}')

    seen = [event for event in events(client, subscription) if event['type'] == 'view.updated']
    subscription.close()

    assert [event['data']['action'] for event in seen] == ['created', 'updated', 'deleted']
    assert seen[1]['data']['view']['pinned'] is True
