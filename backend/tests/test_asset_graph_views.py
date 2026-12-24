"""
Saved asset graph views keep a name and the graph's state per workspace
(names unique, other workspace cannot see or change them), and a snapshot
is the graph with its state as JSON, masked under the export policy.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, workspace_url


def test_views_are_saved_renamed_and_deleted(client: TestClient, workspace: dict) -> None:
    base = f'{workspace_url()}/assets/graph/views'
    state = {'review': ['accepted'], 'focus': 3, 'depth': 2, 'include_targets': True, 'layout': 'radial'}

    created = client.post(base, json={'name': 'Login surface', 'state': state})

    assert created.status_code == 201, created.text
    assert created.json()['state']['layout'] == 'radial'
    assert client.post(base, json={'name': 'Login surface', 'state': {}}).status_code == 409

    view = created.json()

    assert client.patch(f'{base}/{view["id"]}', json={'name': 'Auth surface'}).json()['name'] == 'Auth surface'

    assert client.delete(f'{base}/{view["id"]}').status_code == 204


def test_snapshot_is_the_graph_with_its_state(client: TestClient, workspace: dict) -> None:
    seed_flows(client, [{'host': '127.0.0.1', 'path': '/api/users'}])
    client.post(f'{workspace_url()}/assets/sync')

    response = client.get(f'{workspace_url()}/assets/graph/snapshot', params={'review': 'discovered', 'view': 'All', 'reveal': 'false'})

    assert response.status_code == 200, response.text
    assert response.headers['content-disposition'].startswith('attachment; filename="asset-graph-')

    document = response.json()

    assert document['view'] == 'All' and document['redacted'] is True
    assert document['state']['review'] == ['discovered']
    assert document['nodes'] == len(document['graph']['nodes'])
