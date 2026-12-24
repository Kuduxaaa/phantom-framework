"""
The history search language: words in the host or path, `type:`,
`body:`, `since:` and `until:`, in lists and in saved views, and unknown
operators kept as words.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.proxy.search_terms import parse_search
from tests.annotations_support import seed_flows


def test_parsing_words_operators_and_quotes() -> None:
    terms = parse_search('login type:JSON body:"session expired" since:2026-11-30 until:2026-11-30T18:00 color:red')

    assert terms.text == 'login color:red'
    assert terms.mime == 'json' and terms.body == 'session expired'
    assert terms.since == datetime(2026, 11, 30, tzinfo=timezone.utc)
    assert terms.until == datetime(2026, 11, 30, 18, tzinfo=timezone.utc)
    assert parse_search('until:2026-11-30').until == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert parse_search('since:yesterday').text == 'since:yesterday'
    assert parse_search('   ').empty


def test_operators_filter_history(client: TestClient, vault: dict) -> None:
    old = datetime.now(timezone.utc) - timedelta(days=3)
    ids = seed_flows(client, vault['id'], [
        {'path': '/api/login', 'mime_type': 'application/json', 'response_body': b'{"error": "session expired"}'},
        {'path': '/login', 'mime_type': 'text/html', 'request_body': b'user=admin'},
        {'path': '/old', 'mime_type': 'application/json', 'created_at': old.replace(tzinfo=None)},
    ])

    def found(search: str) -> list:
        return sorted(flow['id'] for flow in client.get(f'/api/v1/vaults/{vault["id"]}/flows', params={'search': search}).json())

    since = (datetime.now(timezone.utc) - timedelta(days=1)).date().isoformat()

    assert found('login') == ids[:2]
    assert found('type:json') == [ids[0], ids[2]]
    assert found('body:"session expired"') == [ids[0]]
    assert found('body:user=admin') == [ids[1]]
    assert found(f'type:json since:{since}') == [ids[0]]
    assert found(f'until:{since}') == [ids[2]]
    assert found('login type:html') == [ids[1]]


def test_saved_views_use_the_same_language(client: TestClient, vault: dict) -> None:
    ids = seed_flows(client, vault['id'], [
        {'path': '/a', 'mime_type': 'application/json'},
        {'path': '/b', 'mime_type': 'text/html'},
    ])

    view = client.post(f'/api/v1/vaults/{vault["id"]}/views', json={'name': 'JSON', 'query': {'v': 1, 'search': 'type:json'}})

    assert view.status_code == 201, view.text

    listed = client.get(f'/api/v1/vaults/{vault["id"]}/flows', params={'view_id': view.json()['id']}).json()

    assert [flow['id'] for flow in listed] == [ids[0]]


def test_source_keeps_one_origin(client: TestClient, vault: dict) -> None:
    from app.models.proxy_flow import FlowSource

    ids = seed_flows(client, vault['id'], [
        {'path': '/browsed', 'source': FlowSource.PROXY},
        {'path': '/sent', 'source': FlowSource.REPLAY},
        {'path': '/imported', 'source': FlowSource.IMPORT},
    ])

    def found(search: str) -> list:
        return sorted(flow['id'] for flow in client.get(f'/api/v1/vaults/{vault["id"]}/flows', params={'search': search}).json())

    assert found('source:browser') == [ids[0]]
    assert found('source:repeater') == [ids[1]] == found('source:replay')
    assert found('source:har') == [ids[2]]
    assert parse_search('source:carrier').text == 'source:carrier'


def test_status_method_host_path_and_port(client: TestClient, vault: dict) -> None:
    ids = seed_flows(client, vault['id'], [
        {'host': 'shop.test', 'port': 8443, 'path': '/api/orders', 'method': 'GET', 'status_code': 200},
        {'host': 'shop.test', 'port': 80, 'path': '/api/orders', 'method': 'POST', 'status_code': 404},
        {'host': 'cdn.test', 'port': 80, 'path': '/a.js', 'method': 'GET', 'status_code': 403},
    ])

    def found(search: str) -> list:
        return sorted(flow['id'] for flow in client.get(f'/api/v1/vaults/{vault["id"]}/flows', params={'search': search}).json())

    assert found('8443') == ids[:1] and found('404') == [ids[1]]
    assert found('shop.test:8443/api') == ids[:1]
    assert found('status:404') == [ids[1]] and found('status:4xx') == ids[1:]
    assert found('method:post') == [ids[1]] and found('port:80 host:cdn') == [ids[2]]
    assert found('path:/orders status:2xx') == ids[:1]
    assert parse_search('status:oops').text == 'status:oops'
