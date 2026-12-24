"""
Graph views: focus walks with depth and node budgets, filtered views,
finding nodes, layout hints, and no traffic.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import target
from tests.assets_support import assets_url, by_key, shop_flows, sync
from tests.comparer_support import call


def graph(client: TestClient, expect: int = 200, **params) -> dict:
    """
    One graph view.
    """

    response = client.get(f'{assets_url()}/graph', params=params)

    assert response.status_code == expect, response.text

    return response.json()


def test_focus_graph_walks_by_depth_and_budget(client: TestClient) -> None:
    """
    Depth 1 around the domain reaches its subdomains; depth 2 reaches
    their services, endpoints and technologies; the node budget
    truncates; unknown focus assets are not found.
    """
    shop_flows(client)
    sync(client)
    assets = by_key(client)
    domain = assets['domain shop.test']['id']

    near = graph(client, focus=domain, depth=1)
    far = graph(client, focus=domain, depth=2)
    small = graph(client, focus=domain, depth=3, limit=3)

    labels = {node['label'] for node in near['nodes']}

    assert near['focus'] == f'asset:{domain}' and {'shop.test', 'api.shop.test', 'shop.test:80/http'} <= labels
    assert 'api.shop.test:443/https' not in labels and near['depth'] == 1
    assert {node['type'] for node in far['nodes']} >= {'domain', 'subdomain', 'service', 'endpoint', 'technology', 'websocket', 'api'}
    assert all(edge['source'].startswith('asset:') and edge['relation'] for edge in far['edges'])
    assert len(small['nodes']) == 3 and small['truncated'] is True and small['node_limit'] == 3
    assert graph(client, 404, focus=999_999)['error']['code'] == 'not_found'
    assert graph(client, 422, focus=domain, depth=4)


def test_filtered_graph_with_findings_targets_and_hints(client: TestClient) -> None:
    """
    Without a focus the filter selects the nodes; findings and targets
    join as their own nodes; nodes carry level and group, groups are
    counted.
    """
    shop_flows(client)
    owner = target(client, 'api.shop.test')
    call(client, 'POST', '/api/v1/findings', 201, target_id=owner['id'], title='SQLi', affected_url='https://api.shop.test/users/5', severity='high')
    sync(client)

    hosts = graph(client, type=['domain', 'subdomain'], include_targets=True)
    kinds = {node['kind'] for node in hosts['nodes']}
    finding = next(node for node in hosts['nodes'] if node['kind'] == 'finding')
    domain = next(node for node in hosts['nodes'] if node.get('type') == 'domain')

    assert kinds == {'asset', 'finding', 'target'} and finding['label'] == 'SQLi' and finding['severity'] == 'high' and finding['level'] == 5
    assert domain['level'] == 0 and domain['group'] == 'shop.test' and hosts['groups'][0] == {'id': 'shop.test', 'label': 'shop.test', 'node_count': 2}
    assert any(edge['relation'] == 'affected_by' and edge['target'] == finding['id'] for edge in hosts['edges'])
    assert {node['kind'] for node in graph(client, type='subdomain', include_findings=False)['nodes']} == {'asset'}


def test_expanding_never_sends_traffic(client: TestClient, monkeypatch) -> None:
    """
    A graph read with every option opens no outbound connection.
    """

    import socket
    shop_flows(client)
    sync(client)
    host = by_key(client)['subdomain api.shop.test']['id']
    opened = []
    original = socket.socket.connect

    def spy(self, address):
        """
        Record outbound connections.
        """

        opened.append(address)

        return original(self, address)

    monkeypatch.setattr(socket.socket, 'connect', spy)
    graph(client, focus=host, depth=3, include_targets=True)

    assert opened == []
