"""
Sending Repeater tabs end to end against a real local server: recorded
flow and send, timing, errors, scope refusals, redirects, Content-Length
handling, cancellation and the events announced.
"""

import threading
import time

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.conftest import free_port
from tests.intruder_support import target_server
from tests.payloads_support import events
from tests.repeater_support import API, create, raw, stored_sends, tabs_url, target_tab, verb


def flows(client: TestClient, ) -> List[Dict[str, Any]]:
    """
    The workspace's history.
    """

    return client.get(f'{API}/flows').json()


def test_send_records_flow_send_and_timing(client: TestClient, workspace: dict) -> None:
    """
    A send goes out exactly as written (no client default headers),
    records a replay flow and a completed send with the request revision,
    and announces `repeater.updated` (sending), `proxy.flow` and
    `repeater.sent`.
    """

    subscription = client.app.state.container.bus.subscribe()

    with target_server() as target:
        tab = target_tab(client, target, raw=raw('/echo?q=1', 'POST', ['X-Test: é'], 'hello'))
        result = verb(client, tab['id'], 'send')
        received = target.received[-1]

    announced = [event for event in events(client, subscription) if event['type'] in ('repeater.updated', 'repeater.sent', 'proxy.flow')]
    subscription.close()

    send, flow = result['send'], result['flow']
    names = [name.lower() for name, _ in received['headers']]

    assert received['method'] == 'POST' and received['body'] == 'hello' and received['query'] == 'q=1'
    assert dict(received['headers'])['Content-Length'] == '5' and 'user-agent' not in names and 'accept-encoding' not in names
    assert dict(received['headers'])['X-Test'] == 'é'
    assert send['status'] == 'completed' and send['status_code'] == 200 and send['error'] is None
    assert send['method'] == 'POST' and send['url'] == f'http://127.0.0.1:{target.port}/echo?q=1'
    assert send['raw'] == tab['raw'] and send['options'] == tab['settings'] and send['actor'] == 'user'
    assert send['duration_ms'] >= 0 and send['response_size'] == flow['response_size'] and send['flow_id'] == flow['id']
    assert flow['source'] == 'replay' and flow['status_code'] == 200 and flow['in_scope'] is True
    assert result['tab']['send_count'] == 1 and result['tab']['last_send']['id'] == send['id'] and result['tab']['sending'] is False
    assert [item['id'] for item in flows(client)] == [flow['id']]
    assert [event['type'] for event in announced] == ['repeater.updated', 'repeater.updated', 'proxy.flow', 'repeater.sent']
    assert announced[1]['data']['action'] == 'sending' and announced[1]['data']['tab']['sending'] is True
    assert announced[3]['data']['tab_id'] == tab['id'] and announced[3]['data']['send']['id'] == send['id']
    assert 'raw' not in announced[3]['data']['send'] and 'raw' not in announced[1]['data']['tab']


def test_refused_connection_is_a_failed_send(client: TestClient, workspace: dict) -> None:
    """
    A network error is a result, not an HTTP error: the send is failed
    with the error and the flow records it too.
    """

    tab = create(client, raw=raw('/'), scheme='http', host='127.0.0.1', port=free_port(), settings={'timeout': 3})
    result = verb(client, tab['id'], 'send')

    assert result['send']['status'] == 'failed' and 'Connect' in result['send']['error']
    assert result['send']['status_code'] is None and result['send']['response_size'] is None
    assert result['flow']['error'] == result['send']['error'] and result['flow']['status_code'] is None


def test_out_of_scope_and_invalid_drafts_send_nothing(client: TestClient, workspace: dict) -> None:
    """
    An out-of-scope destination or Host header is refused before sending
    and records nothing; so are malformed drafts and closed tabs.
    """

    with target_server() as target:
        outside = create(client, raw=raw('/', host='evil.test'), scheme='http', host='evil.test', port=80)
        host_header = target_tab(client, target, raw=raw('/', host='evil.test'))
        absolute = target_tab(client, target, raw='GET http://evil.test/x HTTP/1.1\n\n')
        malformed = target_tab(client, target, raw='GET / HTTP/1.1\nno colon here\n\n')
        empty = create(client)
        closed = target_tab(client, target)
        verb(client, closed['id'], 'close')

        codes = [
            verb(client, outside['id'], 'send', status=422)['error']['code'],
            verb(client, host_header['id'], 'send', status=422)['error']['code'],
            verb(client, absolute['id'], 'send', status=422)['error']['code'],
            verb(client, malformed['id'], 'send', status=422)['error']['code'],
            verb(client, empty['id'], 'send', status=422)['error']['code'],
            verb(client, closed['id'], 'send', status=409)['error']['code'],
        ]

        received = list(target.received)

    assert codes == ['out_of_scope', 'out_of_scope', 'out_of_scope', 'invalid_value', 'invalid_value', 'invalid_state']
    assert received == [] and stored_sends(client) == [] and flows(client) == []


def test_target_from_host_header_and_draft_changes_on_send(client: TestClient, workspace: dict) -> None:
    """
    Without a target host the Host header names it; draft changes given
    with the send are saved first.
    """

    with target_server() as target:
        tab = create(client, raw=raw('/one', host=f'127.0.0.1:{target.port}'), scheme='http')
        first = verb(client, tab['id'], 'send')
        second = verb(client, tab['id'], 'send', raw=raw('/two', host=f'127.0.0.1:{target.port}'))
        paths = target.paths()

    saved = client.get(f'{tabs_url()}/{tab["id"]}').json()

    assert paths == ['/one', '/two']
    assert first['send']['url'].endswith('/one') and second['send']['url'].endswith('/two')
    assert saved['raw'] == second['send']['raw'] and '/two' in saved['raw']


def test_redirects_and_content_length_settings(client: TestClient, workspace: dict) -> None:
    """
    Redirects are followed only when asked, every hop scope-checked; a
    refused hop is not followed and its redirect is kept as the answer. Content-Length is recomputed unless the
    tab keeps it as written.
    """

    with target_server() as target:
        inside = f'/redirect?to=http://127.0.0.1:{target.port}/landed'
        plain = target_tab(client, target, path=inside)
        follow = target_tab(client, target, path=inside, settings={'follow_redirects': True})
        outside = target_tab(client, target, path='/redirect?to=http://evil.test/', settings={'follow_redirects': True})

        stay = verb(client, plain['id'], 'send')['send']
        landed = verb(client, follow['id'], 'send')['send']
        refused = verb(client, outside['id'], 'send')['send']

        wrong = raw('/len', 'POST', ['Content-Length: 99'], 'abcd')
        fixed = target_tab(client, target, raw=wrong)
        kept = target_tab(client, target, raw=raw('/len', 'POST', ['Content-Length: 4'], 'abcd'), settings={'update_content_length': False})

        verb(client, fixed['id'], 'send')
        verb(client, kept['id'], 'send')
        lengths = [dict(item['headers']).get('Content-Length') for item in target.received if item['path'] == '/len']

    assert stay['status_code'] == 302 and landed['status_code'] == 200
    assert refused['status'] == 'completed' and refused['status_code'] == 302
    assert refused['error'].startswith('Redirect not followed: http://evil.test/') and 'not sent' not in refused['error']
    assert lengths == ['4', '4']


def test_cancel_a_send_in_flight(client: TestClient, workspace: dict) -> None:
    """
    A send in flight shows on the tab, refuses a second send, and is
    recorded as cancelled with no flow when cancelled; cancelling an
    idle tab reports nothing to cancel.
    """

    outcome: Dict[str, Any] = {}

    with target_server() as target:
        tab = target_tab(client, target, path='/hang')

        def run() -> None:
            """
            Send in the background.
            """

            outcome['result'] = verb(client, tab['id'], 'send')

        worker = threading.Thread(target=run)
        worker.start()

        deadline = time.monotonic() + 5

        while not client.get(f'{tabs_url()}/{tab["id"]}').json()['sending']:
            assert time.monotonic() < deadline

            time.sleep(0.02)

        busy = verb(client, tab['id'], 'send', status=409)
        cancelled = verb(client, tab['id'], 'cancel')

        worker.join(10)

    idle = verb(client, tab['id'], 'cancel')
    send = outcome['result']['send']

    assert busy['error']['code'] == 'invalid_state'
    assert cancelled == {'tab_id': tab['id'], 'cancelled': True} and idle == {'tab_id': tab['id'], 'cancelled': False}
    assert send['status'] == 'cancelled' and send['flow_id'] is None and send['status_code'] is None
    assert send['error'] == 'Cancelled before the response was complete' and send['duration_ms'] < 3000
    assert outcome['result']['flow'] is None and flows(client) == []
    assert outcome['result']['tab']['sending'] is False


def test_sends_started_together_reach_the_target_once(client: TestClient, workspace: dict) -> None:
    """
    Of several sends of one tab started at the same moment, one goes out;
    the others are refused without a request leaving.
    """

    answers: List[int] = []
    together = threading.Barrier(6)

    with target_server() as target:
        tab = target_tab(client, target, path='/slow?ms=1500')

        def run() -> None:
            """
            Send at the same moment as the others.
            """

            together.wait(10)
            answers.append(client.post(f'{tabs_url()}/{tab["id"]}/send', json={}).status_code)

        workers = [threading.Thread(target=run) for _ in range(6)]

        for worker in workers:
            worker.start()

        for worker in workers:
            worker.join(30)

        received = len(target.received)

    assert received == answers.count(200)
    assert sorted(set(answers)) == [200, 409]


def test_no_database_connection_is_held_while_a_target_answers(client: TestClient, workspace: dict) -> None:
    """
    A handful of slow targets would otherwise use up the pool and stop
    the whole interface.
    """

    pool = client.app.state.container.session_factory.kw['bind'].pool

    with target_server() as target:
        tab = target_tab(client, target, path='/slow?ms=1500')

        for path, body in (
            (f'{tabs_url()}/{tab["id"]}/send', {}),
            (f'{API}/replay', {'method': 'GET', 'url': f'{target.origin}/slow?ms=1500'}),
        ):
            before = len(target.received)
            worker = threading.Thread(target=client.post, args=(path,), kwargs={'json': body})
            worker.start()
            deadline = time.monotonic() + 1

            while len(target.received) == before or pool.checkedout():
                assert time.monotonic() < deadline, f'{path} keeps a connection'

                time.sleep(0.02)

            assert worker.is_alive()

            worker.join(10)
