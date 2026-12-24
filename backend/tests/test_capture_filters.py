"""
Capture filter settings over REST and through the running proxy: what is
recorded, what is only relayed and counted, validation and persistence.
"""

from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import API, put_capture, sized_server, start_proxy, stored_flows, through_proxy
from tests.test_proxy_intercept import wait_until
from tests.test_proxy_settings import build_client


def test_defaults_record_everything(client: TestClient) -> None:
    """
    Out of the box every exchange is recorded, the static preset is off
    and its contents are described.
    """

    state = client.get(f'{API}/proxy/capture').json()

    assert state['in_scope_only'] is False and state['exclude_static'] is False and state['rules'] == []
    assert 'png' in state['static_preset']['extensions'] and 'image/' in state['static_preset']['mime_prefixes']
    assert state['counters'] == {
        'skipped':            0,
        'skipped_by_reason':  {},
        'dropped':            0,
        'buffered_bytes':     0,
        'budget_truncations': 0,
        'ws_dropped_frames':  0,
    }
    assert state['ws_max_frames'] == 10_000 and state['ws_max_bytes'] == 32 * 1024 * 1024


def test_rules_are_validated_with_their_index(client: TestClient) -> None:
    """
    A bad rule is refused naming its index and field; nothing is saved.
    """

    rules = [
        {'action': 'exclude', 'field': 'host', 'operator': 'equals', 'value': 'cdn.test'},
        {'action': 'exclude', 'field': 'path', 'operator': 'regex', 'value': '(broken'},
    ]

    response = client.put(f'{API}/proxy/capture', json={'rules': rules})

    assert response.status_code == 422
    assert response.json()['error']['details'] == {'index': 1, 'field': 'value'}
    assert client.get(f'{API}/proxy/capture').json()['rules'] == []

    assert client.put(f'{API}/proxy/capture', json={'rules': [{**rules[0], 'field': 'status'}]}).status_code == 422
    assert client.put(f'{API}/proxy/capture', json={'rules': [{**rules[0], 'value': 'x' * 513}]}).status_code == 422
    assert client.put(f'{API}/proxy/capture', json={'unknown': True}).status_code == 422


def test_settings_keep_rule_ids_and_survive_a_restart(settings: Settings) -> None:
    """
    Ids assigned on save are stable, and the saved settings are applied
    when the backend starts again.
    """

    rule = {'action': 'exclude', 'field': 'extension', 'operator': 'one_of', 'value': 'png, jpg', 'note': 'images'}

    with build_client(settings) as client:
        saved = put_capture(client, in_scope_only=True, rules=[rule], max_body_bytes=4096)
        rule_id = saved['rules'][0]['id']

        again = put_capture(client, in_scope_only=True, rules=saved['rules'], max_body_bytes=4096)

        assert again['rules'][0]['id'] == rule_id

    with build_client(settings, create_schema=False) as client:
        state = client.get(f'{API}/proxy/capture').json()

        assert state['in_scope_only'] is True and state['max_body_bytes'] == 4096
        assert state['rules'][0]['id'] == rule_id and state['rules'][0]['value'] == 'png, jpg'
        assert client.app.state.container.proxy.capture.filter.rules[0].id == rule_id


def test_filtered_traffic_is_relayed_counted_and_not_recorded(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Out-of-scope hosts, static assets and excluded paths still reach the
    client but are not stored; each is counted by reason in the proxy
    status, the capture counters and the workspace statistics.
    """

    put_capture(client, in_scope_only=True, exclude_static=True, rules=[
        {'action': 'exclude', 'field': 'path', 'operator': 'starts_with', 'value': '/skip'},
    ])

    with sized_server() as base:
        start_proxy(client)
        port = base.rsplit(':', 1)[1]

        for url in (f'{base}/keep', f'http://localhost:{port}/out', f'{base}/logo.png', f'{base}/skip/1'):
            assert through_proxy(settings, url).status_code == 200

    wait_until(lambda: client.get(f'{API}/proxy/status').json()['skipped'] == 3)

    flows = wait_until(lambda: stored_flows(client))
    counters = client.get(f'{API}/proxy/capture').json()['counters']
    stats = client.get(f'{API}/flows/stats').json()

    assert [flow.path for flow in flows] == ['/keep']
    assert counters['skipped_by_reason'] == {'out_of_scope': 1, 'static': 1, 'excluded': 1}
    assert stats['skipped_by_filter'] == 3 and stats['skipped_by_reason'] == counters['skipped_by_reason']


def test_include_rules_record_only_matching_exchanges(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    With an include rule only matching exchanges are recorded; turning
    the filter off records everything again.
    """

    put_capture(client, rules=[{'action': 'include', 'field': 'path', 'operator': 'wildcard', 'value': '/api/*'}])

    with sized_server() as base:
        start_proxy(client)

        through_proxy(settings, f'{base}/api/users')
        through_proxy(settings, f'{base}/home')

        wait_until(lambda: client.get(f'{API}/proxy/status').json()['skipped'] == 1)

        put_capture(client)
        through_proxy(settings, f'{base}/home')

        wait_until(lambda: len(stored_flows(client)) == 2)

    assert [flow.path for flow in stored_flows(client)] == ['/api/users', '/home']
    assert client.get(f'{API}/proxy/capture').json()['counters']['skipped_by_reason'] == {'not_included': 1}
