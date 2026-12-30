"""
Comparing the routes a check found in the code against what a scan or
the proxy has actually reached on a target (`route_check.py`).
"""

from typing import Optional

from fastapi.testclient import TestClient

from app.models import FlowSource
from app.services.route_check import endpoints_on, reached_at, route_notes
from tests.annotations_support import seed_flows, target, workspace_url


def route(method: str, path: str) -> dict:
    return {'method': method, 'path': path, 'handler': 'h', 'file': 'app.py', 'line': 1}


def test_nothing_is_said_when_no_route_was_found_in_the_code() -> None:
    assert route_notes([], frozenset({('GET', '/x')})) == []


def test_a_fully_reached_set_of_routes_says_so() -> None:
    routes = [route('GET', '/x'), route('POST', '/y')]
    observed = frozenset({('GET', '/x'), ('POST', '/y')})

    assert route_notes(routes, observed) == ['2 routes found in the code, 2 already reached by a scan or the proxy']


def test_an_unreached_route_is_named() -> None:
    notes = route_notes([route('GET', '/x'), route('POST', '/y')], frozenset({('GET', '/x')}))

    assert notes == ['2 routes found in the code, 1 already reached by a scan or the proxy', 'Not yet reached: POST /y']


def test_an_endpoint_with_no_matching_route_is_named() -> None:
    notes = route_notes([route('GET', '/x')], frozenset({('GET', '/x'), ('DELETE', '/z')}))

    assert notes == ['1 route found in the code, 1 already reached by a scan or the proxy', 'Answered but match no route the check found: DELETE /z']


def test_more_than_shown_are_counted() -> None:
    routes = [route('GET', f'/r{i}') for i in range(7)]
    notes = route_notes(routes, frozenset())

    assert notes[1] == 'Not yet reached: GET /r0, GET /r1, GET /r2, GET /r3, GET /r4 and 2 more'


def test_endpoints_on_reads_what_was_synced(client: TestClient, workspace: dict) -> None:
    target(client, '127.0.0.1')
    seed_flows(client, [{'host': '127.0.0.1', 'method': 'POST', 'path': '/orders/42'}])

    assert client.post(f'{workspace_url()}/assets/sync').status_code == 200

    async def read() -> frozenset:
        async with client.app.state.container.session_factory() as session:
            return await endpoints_on(session, '127.0.0.1')

    assert client.portal.call(read) == {('POST', '/orders/{id}')}


def test_endpoints_on_is_empty_for_an_unknown_host(client: TestClient, workspace: dict) -> None:
    async def read() -> frozenset:
        async with client.app.state.container.session_factory() as session:
            return await endpoints_on(session, 'nothing.test')

    assert client.portal.call(read) == frozenset()


def reached(client: TestClient, method: str, path: str, host: str = '127.0.0.1') -> Optional[str]:
    async def read() -> Optional[str]:
        async with client.app.state.container.session_factory() as session:
            return await reached_at(session, host, {'method': method, 'path': path})

    return client.portal.call(read)


def test_a_route_is_found_where_it_was_really_reached(client: TestClient, workspace: dict) -> None:
    assert reached(client, 'GET', '/orders/{id}') is None

    seed_flows(client, [
        {'host': '127.0.0.1', 'scheme': 'http', 'port': 8081, 'path': '/orders/42', 'query': 'token=s3cret'},
        {'host': '127.0.0.1', 'scheme': 'http', 'port': 8081, 'path': '/orders/43', 'status_code': 500},
        {'host': '127.0.0.1', 'scheme': 'http', 'port': 8081, 'path': '/orders/44/items'},
        {'host': 'elsewhere.test', 'path': '/orders/45'},
    ])

    assert reached(client, 'get', '/orders/{id}') == 'http://127.0.0.1:8081/orders/42'
    assert reached(client, 'GET', '/orders/{id}', '*.test') == 'https://elsewhere.test/orders/45'
    assert reached(client, 'POST', '/orders/{id}') is None
    assert reached(client, 'GET', '/orders') is None


def test_a_guess_or_an_attack_does_not_count_as_reached(client: TestClient, workspace: dict) -> None:
    seed_flows(client, [
        {'host': '127.0.0.1', 'path': '/missing', 'status_code': 404, 'source': FlowSource.SCAN},
        {'host': '127.0.0.1', 'path': '/silent', 'status_code': None},
        {'host': '127.0.0.1', 'path': '/tried', 'source': FlowSource.INTRUDER},
        {'host': '127.0.0.1', 'path': '/api/orders'},
    ])

    assert [reached(client, 'GET', path) for path in ('/missing', '/silent', '/tried', '/orders')] == [None] * 4
