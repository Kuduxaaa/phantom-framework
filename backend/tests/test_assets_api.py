"""
Asset REST: filters and keyset paging, counts, detail, manual entry,
review (single and bulk), custom fields and notes, deletion, targets and
findings, history bounds and events.
"""

from fastapi.testclient import TestClient

from app.core.assets.limits import MAX_EVENTS_PER_ASSET
from tests.annotations_support import tag, target
from tests.assets_support import assets_url, by_key, create, detail, history_rows, listing, scoped_workspace, shop_flows, sync
from tests.comparer_support import call
from tests.payloads_support import events


def test_list_filters_and_keyset_paging(client: TestClient) -> None:
    """
    Type, review, scope, search, source and host filters select; pages
    continue from the cursor without repeats; totals follow the filter.
    """

    scoped_workspace(client)
    shop_flows(client)
    sync(client)

    every = listing(client, limit=500)
    endpoints = listing(client, type='endpoint')
    first = listing(client, limit=3, sort='value')
    second = listing(client, limit=3, sort='value', cursor=first['next_cursor'])

    assert endpoints['total'] == 4 and {item['type'] for item in endpoints['items']} == {'endpoint'}
    assert listing(client, type=['domain', 'subdomain'])['total'] == 2
    assert listing(client, search='USERS')['total'] == 1 and listing(client, scope='unknown')['total'] == 3
    assert listing(client, source='proxy_flow')['total'] == every['total'] and listing(client, source='manual')['total'] == 0
    assert listing(client, host='shop.test', type='service')['items'][0]['key'] == 'shop.test:80/http'
    assert not {item['id'] for item in first['items']} & {item['id'] for item in second['items']}
    assert [item['value'] for item in first['items'] + second['items']] == sorted(item['value'] for item in first['items'] + second['items'])
    assert listing(client, 422, type='planet')['error']['code'] == 'invalid_value'
    assert listing(client, 422, cursor='not-a-cursor')['error']['code'] == 'invalid_value'

    for sort in ('last_seen', 'first_seen', 'confidence', 'observations'):
        page = listing(client, limit=3, sort=sort)

        assert listing(client, limit=3, sort=sort, cursor=page['next_cursor'])['items'], sort
        assert listing(client, 422, sort=sort, cursor=first['next_cursor'])['error']['code'] == 'invalid_value', sort


def test_counts_detail_review_fields_and_note(client: TestClient) -> None:
    """
    Counts by type, review and scope; the detail has observations with
    their flows, relations and history; review, custom fields and the
    note change with history entries; tags filter through annotations.
    """
    shop_flows(client)
    sync(client)
    host = by_key(client)['subdomain api.shop.test']
    counts = call(client, 'GET', f'{assets_url()}/counts')

    assert counts['by_type']['endpoint'] == 4 and counts['by_review'] == {'discovered': counts['total']} and counts['pending_flows'] == 0

    full = detail(client, host['id'])

    assert full['links']['flows'] == 6 and full['observations'][0]['exists'] is True and full['history'][-1]['kind'] == 'created'

    changed = call(client, 'PATCH', f'{assets_url()}/{host["id"]}', review='accepted', custom_fields={'owner': 'team-a'}, note='Main API')
    important = tag(client, 'important')
    call(client, 'PUT', f'/api/v1/annotations/asset/{host["id"]}', tag_ids=[important['id']], note='Main API')

    assert changed['review'] == 'accepted' and changed['custom_fields'] == {'owner': 'team-a'} and changed['note'] == 'Main API'
    assert [entry['kind'] for entry in changed['history'][:2]] == ['edited', 'reviewed'] and changed['reviewed_at']
    assert listing(client, tag=important['id'])['items'][0]['id'] == host['id']
    assert listing(client, review='accepted')['items'][0]['has_note'] is True

    page = client.get(f'{assets_url()}/{host["id"]}/observations', params={'limit': 2}).json()
    rest = client.get(f'{assets_url()}/{host["id"]}/observations', params={'limit': 10, 'cursor': page['next_cursor']}).json()

    assert len(page['items']) == 2 and len(rest['items']) == 4 and rest['next_cursor'] is None


def test_bulk_review_and_delete(client: TestClient) -> None:
    """
    A bulk decision changes only assets of the workspace in another state;
    deleting removes the asset, its edges and annotation, and a later
    sync of the same evidence recreates it as discovered.
    """
    shop_flows(client)
    sync(client)
    assets = by_key(client)
    ids = [item['id'] for item in assets.values() if item['type'] == 'endpoint']

    result = call(client, 'POST', f'{assets_url()}/review', ids=ids + [999_999], review='ignored')
    again = call(client, 'POST', f'{assets_url()}/review', ids=ids, review='ignored')

    assert result['updated'] == 4 and sorted(result['ids']) == sorted(ids) and again['updated'] == 0
    assert listing(client, review='ignored')['total'] == 4

    host = assets['subdomain api.shop.test']['id']
    call(client, 'PUT', f'/api/v1/annotations/asset/{host}', bookmarked=True)
    call(client, 'DELETE', f'{assets_url()}/{host}', 204)

    detail(client, host, 404)
    assert client.get('/api/v1/annotations', params={'kind': 'asset'}).json() == []

    call(client, 'POST', f'{assets_url()}/rebuild')

    assert by_key(client)['subdomain api.shop.test']['review'] == 'discovered'


def test_manual_entry_targets_and_findings(client: TestClient) -> None:
    """
    A manual endpoint brings its host, domain and service; a target is
    accepted with a `belongs_to` edge; a finding's URL links its assets
    `affected_by` it; deleting the finding drops the edge at the next
    sync.
    """
    manual = create(client, type='endpoint', value='POST https://pay.shop.test/charge/{chargeId}', custom_fields={'note': 'from docs'})
    owner = target(client, 'pay.shop.test')
    issue = call(client, 'POST', '/api/v1/findings', 201, target_id=owner['id'], title='IDOR', affected_url='https://pay.shop.test/charge/42')
    result = sync(client)
    assets = by_key(client)
    endpoint = detail(client, manual['id'])

    assert manual['review'] == 'accepted' and manual['key'] == 'POST https://pay.shop.test:443/charge/{id}' and manual['custom_fields'] == {'note': 'from docs'}
    assert {'subdomain pay.shop.test', 'domain shop.test', 'service pay.shop.test:443/https', 'endpoint GET https://pay.shop.test:443/charge/{id}'} <= set(assets)
    assert result['records_read'] == {'targets': 1, 'scans': 0, 'findings': 1}
    assert assets['subdomain pay.shop.test']['review'] == 'accepted' and assets['subdomain pay.shop.test']['finding_count'] == 1
    assert listing(client, has_findings=True)['total'] == 3 and endpoint['links']['findings'] == 0

    host = detail(client, assets['subdomain pay.shop.test']['id'])
    peers = {(edge['relation'], edge['peer']['kind']): edge['peer'] for edge in host['relations']}

    assert peers[('affected_by', 'finding')]['label'] == 'IDOR' and peers[('belongs_to', 'target')]['label'] == 'pay.shop.test'

    call(client, 'DELETE', f'/api/v1/findings/{issue["id"]}', 204)

    assert sync(client)['pruned_relations'] == 3 and listing(client, has_findings=True)['total'] == 0
    assert create(client, 422, type='service', value='no-port.test')['error']['code'] == 'invalid_value'


def test_history_is_bounded_and_events_carry_counts_only(client: TestClient) -> None:
    """
    History keeps the newest entries only; events name ids and counts,
    never values.
    """
    subscription = client.app.state.container.bus.subscribe()
    asset = create(client, type='domain', value='secret-name.shop.test')

    for index in range(MAX_EVENTS_PER_ASSET + 5):
        call(client, 'PATCH', f'{assets_url()}/{asset["id"]}', review='ignored' if index % 2 == 0 else 'accepted')

    shop_flows(client)
    sync(client)
    call(client, 'DELETE', f'{assets_url()}/{asset["id"]}', 204)

    seen = [event for event in events(client, subscription) if event['type'].startswith('asset')]
    subscription.close()
    kinds = {event['type'] for event in seen}

    assert kinds == {'asset.updated', 'assets.synced', 'asset.deleted'} and 'secret-name' not in str(seen)
    assert next(event for event in seen if event['type'] == 'assets.synced')['data']['flows_read'] == 7

    later = create(client, type='domain', value='bounded.test')

    for index in range(MAX_EVENTS_PER_ASSET + 3):
        call(client, 'PATCH', f'{assets_url()}/{later["id"]}', custom_fields={'n': str(index)})

    newest = detail(client, later['id'])['history']

    assert history_rows(client, later['id']) == MAX_EVENTS_PER_ASSET
    assert newest[0]['details'] == {'fields': ['n']} and all(entry['kind'] == 'edited' for entry in newest)
