"""
Inventory sync from captured flows: hosts, services, endpoint templates,
technologies and relations; idempotency, the per-workspace watermark,
rebuild and scope state.
"""

from fastapi.testclient import TestClient

from app.models import FlowSource
from tests.annotations_support import seed_flows
from tests.assets_support import assets_url, by_key, detail, scoped_workspace, shop_flows, sync
from tests.comparer_support import call


def test_sync_derives_typed_assets_from_flows(client: TestClient) -> None:
    """
    Hosts, the domain, services, templated endpoints (not the static
    file), the WebSocket, the GraphQL API and header technologies are
    derived; query values never reach the inventory.
    """
    shop_flows(client)
    result = sync(client)
    assets = by_key(client)

    assert result['flows_read'] == 7 and result['pending_flows'] == 0 and result['created'] == len(assets)
    assert {'domain shop.test', 'subdomain api.shop.test', 'service api.shop.test:443/https', 'service shop.test:80/http'} <= set(assets)
    assert 'endpoint GET https://api.shop.test:443/users/{id}' in assets
    assert 'endpoint DELETE https://api.shop.test:443/orders/{id}' in assets
    assert not any('logo.png' in key for key in assets)
    assert 'websocket wss://api.shop.test:443/live' in assets and 'api graphql:https://api.shop.test:443/graphql' in assets
    assert {'technology nginx', 'technology php', 'technology apache-http-server'} <= set(assets)

    users = assets['endpoint GET https://api.shop.test:443/users/{id}']

    assert users['observation_count'] == 2 and users['attributes']['parameters'] == ['expand', 'token']
    assert users['value'] == 'GET https://api.shop.test/users/{id}' and 'secret' not in str(assets)
    assert assets['technology php']['attributes']['versions'] == ['8.2.1']
    assert all(item['review'] == 'discovered' for item in assets.values())


def test_paths_a_scan_only_guessed_are_no_endpoints(client: TestClient) -> None:
    """
    A path a scan tried is an endpoint once something answers there; the
    same 404 seen by the proxy was asked for by the application and stays.
    """

    seed_flows(client, [
        {'host': 'api.shop.test', 'path': '/.dummy', 'source': FlowSource.SCAN, 'status_code': 404},
        {'host': 'api.shop.test', 'path': '/silent', 'source': FlowSource.SCAN, 'status_code': None},
        {'host': 'api.shop.test', 'path': '/config', 'source': FlowSource.SCAN, 'status_code': 401},
        {'host': 'api.shop.test', 'path': '/stale-link', 'status_code': 404},
    ])
    sync(client)

    assert {key.rpartition('/')[2] for key in by_key(client) if key.startswith('endpoint')} == {'config', 'stale-link'}


def test_sync_is_idempotent_and_incremental(client: TestClient) -> None:
    """
    A second sync reads nothing; new flows are read past the watermark
    only and counted once.
    """
    shop_flows(client)
    first = sync(client)
    again = sync(client)
    before = by_key(client)

    assert again['flows_read'] == 0 and again['created'] == 0 and again['observed'] == 0
    assert again['flow_watermark'] == first['flow_watermark']

    seed_flows(client, [{'host': 'api.shop.test', 'path': '/users/77'}, {'host': 'new.shop.test', 'path': '/'}])
    counts = call(client, 'GET', f'{assets_url()}/counts')
    third = sync(client)
    after = by_key(client)

    assert counts['pending_flows'] == 2 and third['flows_read'] == 2
    assert after['endpoint GET https://api.shop.test:443/users/{id}']['observation_count'] == before['endpoint GET https://api.shop.test:443/users/{id}']['observation_count'] + 1
    assert 'subdomain new.shop.test' in after and 'subdomain new.shop.test' not in before
    assert call(client, 'GET', f'{assets_url()}/counts')['pending_flows'] == 0


def test_relations_carry_provenance_and_technology_versions(client: TestClient) -> None:
    """
    The domain contains the subdomain, which serves its service, exposes
    its endpoints and uses its technologies with the version on the
    edge; a new version is recorded in the technology's history.
    """
    shop_flows(client)
    sync(client)
    assets = by_key(client)
    host = detail(client, assets['subdomain api.shop.test']['id'])
    edges = {(edge['relation'], edge['direction'], edge['peer']['label']): edge for edge in host['relations']}

    assert ('contains', 'in', 'shop.test') in edges and ('serves', 'out', 'api.shop.test:443/https') in edges
    assert edges[('uses', 'out', 'nginx')]['details']['version'] == '1.25.3' and edges[('uses', 'out', 'nginx')]['sources'] == {'proxy_flow': 2}
    assert edges[('exposes', 'out', 'GET https://api.shop.test/users/{id}')]['origin'] == 'proxy_flow'

    seed_flows(client, [{'host': 'api.shop.test', 'path': '/health', 'response_headers': [['server', 'nginx/1.27.0']]}])
    sync(client)

    nginx = detail(client, assets['technology nginx']['id'])
    changes = [entry for entry in nginx['history'] if entry['kind'] == 'changed']

    assert changes and changes[0]['details'] == {'field': 'version', 'host': 'api.shop.test', 'previous': '1.25.3', 'current': '1.27.0'}
    assert nginx['attributes']['versions'] == ['1.25.3', '1.27.0']


def test_scope_state_follows_the_workspace_scope(client: TestClient) -> None:
    """
    Assets of in-scope hosts are `in`, others `out`, host-less ones
    `unknown`; a scope change rescopes them with a history entry and an
    event, and review is never touched.
    """

    scoped_workspace(client)
    shop_flows(client)
    seed_flows(client, [{'host': 'cdn.other.test', 'path': '/x'}])
    sync(client)
    assets = by_key(client)

    assert assets['subdomain api.shop.test']['scope'] == 'in' and assets['subdomain cdn.other.test']['scope'] == 'out'
    assert assets['technology nginx']['scope'] == 'unknown'

    call(client, 'PATCH', '/api/v1/workspace', scope_rules={'in': ['*.shop.test'], 'out': ['api.shop.test']})
    after = by_key(client)
    host = detail(client, after['subdomain api.shop.test']['id'])

    assert after['subdomain api.shop.test']['scope'] == 'out' and after['domain shop.test']['scope'] == 'out'
    assert any(entry['kind'] == 'scoped' and entry['details'] == {'from': 'in', 'to': 'out'} for entry in host['history'])
    assert after['subdomain api.shop.test']['review'] == 'discovered'


def test_rebuild_recomputes_derived_evidence_and_marks_removed(client: TestClient) -> None:
    """
    After flows are deleted, a rebuild recomputes counts, marks assets
    without evidence as removed, keeps reviews and manual assets, and a
    flow showing the asset again restores it.
    """
    shop_flows(client)
    sync(client)
    assets = by_key(client)
    host = assets['subdomain api.shop.test']['id']
    call(client, 'PATCH', f'{assets_url()}/{host}', review='accepted')
    manual = call(client, 'POST', assets_url(), 201, type='technology', value='Laravel')

    call(client, 'DELETE', '/api/v1/flows')
    result = sync(client, rebuild=True)
    after = by_key(client)

    assert result['rebuild'] is True and result['flows_read'] == 0 and result['removed'] >= 10
    assert after['subdomain api.shop.test']['active'] is False and after['subdomain api.shop.test']['review'] == 'accepted'
    assert after['subdomain api.shop.test']['observation_count'] == 0 and after['technology laravel']['active'] is True
    assert detail(client, manual['id'])['sources']['manual']['count'] == 1
    assert any(entry['kind'] == 'removed' for entry in detail(client, host)['history'])

    seed_flows(client, [{'host': 'api.shop.test', 'path': '/'}])
    sync(client)

    restored = detail(client, host)

    assert restored['active'] is True and restored['history'][0]['kind'] == 'restored'
