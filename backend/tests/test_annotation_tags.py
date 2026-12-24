"""
Tag tests: create, list with usage counts, rename, recolour, the palette,
case-insensitive names, the per-workspace limit, deletion (tags leave
annotations and saved views; emptied annotations go) and events.
"""

from fastapi.testclient import TestClient

from app.core.annotations import limits
from tests.annotations_support import annotate, count_rows, seed_flows, tag, workspace_url
from tests.payloads_support import events


def test_tag_lifecycle_and_palette(client: TestClient, workspace: dict) -> None:
    """
    A tag is created grey by default, listed by name with its usage,
    renamed and recoloured; colours outside the palette and duplicate
    names (any case) are refused.
    """

    base = workspace_url()
    auth = tag(client, 'auth')
    idor = tag(client, 'IDOR-candidate', 'red')

    assert auth['color'] == 'gray' and auth['count'] == 0
    assert idor['name'] == 'IDOR-candidate' and idor['color'] == 'red'

    assert client.post(f'{base}/tags', json={'name': 'Auth'}).status_code == 409
    assert client.post(f'{base}/tags', json={'name': 'x', 'color': 'magenta'}).status_code == 422
    assert client.post(f'{base}/tags', json={'name': 'a,b'}).status_code == 422
    assert client.post(f'{base}/tags', json={'name': 'x' * 49}).status_code == 422
    assert client.post(f'{base}/tags', json={'name': '   '}).status_code == 422

    flow_id = seed_flows(client, [{}])[0]
    annotate(client, 'flow', flow_id, tag_ids=[idor['id']])

    listed = client.get(f'{base}/tags').json()

    assert [item['name'] for item in listed] == ['auth', 'IDOR-candidate']
    assert [item['count'] for item in listed] == [0, 1]

    renamed = client.patch(f'{base}/tags/{auth["id"]}', json={'name': 'authn', 'color': 'teal'}).json()

    assert renamed['name'] == 'authn' and renamed['color'] == 'teal'
    assert client.patch(f'{base}/tags/{auth["id"]}', json={'name': 'idor-CANDIDATE'}).status_code == 409
    assert client.patch(f'{base}/tags/{auth["id"]}', json={'name': 'AUTHN'}).json()['name'] == 'AUTHN'
    assert client.patch(f'{base}/tags/999999', json={'name': 'x'}).status_code == 404


def test_every_palette_colour_is_accepted(client: TestClient, workspace: dict) -> None:
    """
    The documented palette is exactly the accepted colours.
    """

    palette = ['gray', 'red', 'orange', 'amber', 'green', 'teal', 'blue', 'violet', 'pink']

    for color in palette:
        assert tag(client, f'tag-{color}', color)['color'] == color


def test_tag_limit_per_workspace(client: TestClient, workspace: dict, monkeypatch) -> None:
    """
    A workspace holds at most MAX_TAGS_PER_WORKSPACE tags.
    """

    monkeypatch.setattr('app.services.annotations.tag_service.MAX_TAGS_PER_WORKSPACE', 3)

    for index in range(3):
        tag(client, f't{index}')

    response = client.post(f'{workspace_url()}/tags', json={'name': 'one more'})

    assert response.status_code == 422
    assert response.json()['error']['details'] == {'limit': 3}
    assert limits.MAX_TAGS_PER_WORKSPACE == 500


def test_deleting_a_tag_cleans_annotations_and_views(client: TestClient, workspace: dict) -> None:
    """
    A deleted tag leaves every annotation; an annotation left with nothing
    is deleted, others keep their bookmark, note and other tags. Views
    lose the tag id from their query.
    """

    base = workspace_url()
    doomed = tag(client, 'doomed')
    kept = tag(client, 'kept')
    only, starred, noted, both = seed_flows(client, [{}, {}, {}, {}])

    annotate(client, 'flow', only, tag_ids=[doomed['id']])
    annotate(client, 'flow', starred, tag_ids=[doomed['id']], bookmarked=True)
    annotate(client, 'flow', noted, tag_ids=[doomed['id']], note='check the cookie')
    annotate(client, 'flow', both, tag_ids=[doomed['id'], kept['id']])

    view = client.post(f'{base}/views', json={'name': 'Doomed', 'query': {'v': 1, 'tag_ids': [doomed['id'], kept['id']]}}).json()
    subscription = client.app.state.container.bus.subscribe()

    assert client.delete(f'{base}/tags/{doomed["id"]}').status_code == 204

    seen = [event for event in events(client, subscription) if event['type'] in ('tag.updated', 'view.updated')]
    subscription.close()

    rows = {item['object_id']: item for item in client.get(f'{base}/annotations', params={'kind': 'flow'}).json()}

    assert set(rows) == {starred, noted, both}
    assert rows[starred]['bookmarked'] is True and rows[starred]['tag_ids'] == []
    assert rows[noted]['note'] == 'check the cookie'
    assert rows[both]['tag_ids'] == [kept['id']]
    assert count_rows(client, 'annotation_tags') == 1

    assert client.get(f'{base}/views').json()[0]['query']['tag_ids'] == [kept['id']]
    assert [item['name'] for item in client.get(f'{base}/tags').json()] == ['kept']

    assert seen[0]['type'] == 'tag.updated' and seen[0]['data']['action'] == 'deleted'
    assert seen[0]['data']['tag']['id'] == doomed['id'] and seen[0]['data']['annotations'] == 4
    assert seen[1]['type'] == 'view.updated' and seen[1]['data']['view']['id'] == view['id']


def test_tag_changes_are_announced(client: TestClient, workspace: dict) -> None:
    """
    Creating and updating a tag announces `tag.updated`.
    """

    subscription = client.app.state.container.bus.subscribe()
    created = tag(client, 'auth')
    client.patch(f'{workspace_url()}/tags/{created["id"]}', json={'color': 'blue'})

    seen = [event for event in events(client, subscription) if event['type'] == 'tag.updated']
    subscription.close()

    assert [event['data']['action'] for event in seen] == ['created', 'updated']
    assert seen[1]['data']['tag']['color'] == 'blue'
