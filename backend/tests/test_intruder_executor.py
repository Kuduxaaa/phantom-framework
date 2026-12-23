"""
The Intruder executor against a real local target server: payloads in
the request, exact headers, Content-Length, matchers, the concurrency
limit, the rate limit, retries on network errors only, timeouts, scope
refusal of host-changing payloads, redirects and the upstream TLS
policy.
"""

import time

from fastapi.testclient import TestClient

from app.core.intruder.limits import EVENT_INTERVAL
from app.core.tls import TLS_FAILURE_PREFIX
from tests.intruder_support import action, attacks_url, create, finished, results, target_server, template, values
from tests.payloads_support import events
from tests.tls_server import tls_server


def run(client: TestClient, vault: dict, **fields) -> tuple:
    """
    Create, start and wait for an attack; return it with its results.
    """

    attack = create(client, vault['id'], **fields)
    action(client, vault['id'], attack['id'], 'start')
    done = finished(client, vault['id'], attack['id'])

    return done, results(client, vault['id'], attack['id'])


def test_payloads_reach_the_target_with_exact_headers(client: TestClient, vault: dict) -> None:
    """
    Sniper sends each payload in its position; the template's headers are
    sent as written (no client defaults), Content-Length follows the body,
    matchers are recorded and counters add up.
    """

    with target_server() as target:
        body = '{"user": "§bob§"}'
        attack, rows = run(
            client, vault, target=target,
            template     = template('/echo/§a§', 'POST', ['X-Test: 1', 'Content-Length: 1'], body),
            payload_sets = [values('one', 'twenty-two', processing=[{'op': 'case', 'mode': 'upper'}])],
            matchers     = [{'kind': 'status', 'values': [200]}, {'kind': 'text', 'value': 'TWENTY', 'id': 'long'}],
            options      = {'rate': 50},
        )

        requests = list(target.received)
        received = sorted((item['path'], item['body']) for item in target.received)

    assert attack['status'] == 'completed' and (attack['total'], attack['sent'], attack['errors'], attack['matched']) == (4, 4, 0, 4)
    assert received == [('/echo/ONE', '{"user": "bob"}'), ('/echo/TWENTY-TWO', '{"user": "bob"}'), ('/echo/a', '{"user": "ONE"}'), ('/echo/a', '{"user": "TWENTY-TWO"}')]
    assert [row['index'] for row in rows] == [0, 1, 2, 3]
    assert [row['payloads'] for row in rows][1] == [{'position': '1', 'value': 'TWENTY-TWO', 'captured': False}]
    assert [row['matched'] for row in rows] == [['m1'], ['m1', 'long'], ['m1'], ['m1', 'long']]

    for request in requests:
        names = [name.lower() for name, _value in request['headers']]

        assert 'user-agent' not in names and 'accept' not in names and names.count('content-length') == 1
        assert ['X-Test', '1'] in request['headers'] and ['Content-Length', str(len(request['body'].encode()))] in request['headers']


def test_concurrency_limit_is_observed(client: TestClient, vault: dict) -> None:
    """
    No more requests are in progress at once than the concurrency allows,
    and the limit is reached.
    """

    with target_server() as target:
        attack, rows = run(
            client, vault, target=target,
            template     = template('/slow?ms=300&i=§0§'),
            payload_sets = [{'source': {'kind': 'numbers', 'start': 1, 'stop': 9}}],
            options      = {'concurrency': 3, 'rate': 50},
        )

        peak = target.peak

    assert attack['status'] == 'completed' and len(rows) == 9
    assert peak == 3


def test_rate_limit_is_respected(client: TestClient, vault: dict) -> None:
    """
    Requests are paced at the configured rate, within tolerance.
    """

    with target_server() as target:
        attack, rows = run(
            client, vault, target=target,
            template     = template('/fast?i=§0§'),
            payload_sets = [{'source': {'kind': 'null', 'count': 8}}],
            options      = {'concurrency': 8, 'rate': 5},
        )

        stamps = sorted(item['at'] for item in target.received)

    elapsed = stamps[-1] - stamps[0]

    assert attack['status'] == 'completed' and len(rows) == 8
    assert 7 / 5 * 0.85 <= elapsed <= 7 / 5 + 1.0


def test_network_errors_are_retried_and_http_errors_are_not(client: TestClient, vault: dict) -> None:
    """
    A dropped connection is retried up to `retries` times; a 500 answer is
    a result, not a retry.
    """

    with target_server() as target:
        _attack, retried = run(
            client, vault, target=target,
            template     = template('/flaky?k=§a§&fail=1'),
            payload_sets = [values('a', 'b')],
            options      = {'retries': 2, 'rate': 50},
        )

        _attack, failed = run(
            client, vault, target=target,
            template     = template('/flaky?k=§c§&fail=5'),
            payload_sets = [values('c')],
            options      = {'retries': 1, 'rate': 50},
        )

        _attack, server = run(client, vault, target=target, template=template('/status/§500§'), payload_sets=[values('500')], options={'rate': 50})

        attempts = dict(target.attempts)

    assert [(row['status_code'], row['attempts'], row['error']) for row in retried] == [(200, 2, None), (200, 2, None)]
    assert failed[0]['status_code'] is None and failed[0]['attempts'] == 2 and failed[0]['error'] and failed[0]['sent']
    assert attempts == {'a': 2, 'b': 2, 'c': 2}
    assert (server[0]['status_code'], server[0]['attempts'], server[0]['error']) == (500, 1, None)


def test_timeouts_are_recorded(client: TestClient, vault: dict) -> None:
    """
    A request that gets no answer in time is an error result.
    """

    with target_server() as target:
        attack, rows = run(client, vault, target=target, template=template('/hang?§x§'), payload_sets=[values('x')], options={'timeout': 1, 'retries': 0})

    assert attack['errors'] == 1, (attack, rows)
    assert rows[0]['error'].startswith('ReadTimeout') and rows[0]['duration_ms'] >= 900


def test_payloads_that_leave_the_scope_are_refused(client: TestClient, vault: dict) -> None:
    """
    A payload that moves the Host header or an absolute target to a host
    out of scope is refused and recorded; in-scope variants are sent.
    """

    with target_server() as target:
        _attack, by_header = run(
            client, vault, target=target,
            template     = 'GET /h HTTP/1.1\r\nHost: §127.0.0.1§\r\n\r\n',
            payload_sets = [values(f'127.0.0.1:{target.port}', 'evil.example', 'evil.example:80', '')],
            options      = {'rate': 50},
        )

        _attack, by_target = run(
            client, vault, target=target,
            template     = f'GET §{target.origin}/in§ HTTP/1.1\r\n\r\n',
            payload_sets = [values(f'{target.origin}/in', 'http://evil.example/x')],
            options      = {'rate': 50},
        )

        paths = target.paths()

    assert [row['sent'] for row in by_header] == [True, False, False, False]
    assert 'the Host header names evil.example' in by_header[1]['error'] and by_header[3]['error'].startswith('Out of scope')
    assert [row['sent'] for row in by_target] == [True, False] and by_target[1]['url'] == 'http://evil.example/x'
    assert by_target[1]['error'].startswith('Out of scope: evil.example')
    assert paths == ['/h', '/in']


def test_redirects_are_followed_only_within_scope(client: TestClient, vault: dict) -> None:
    """
    With follow_redirects, each hop is checked: an in-scope redirect
    lands, an out-of-scope one is refused after the first hop was sent.
    """

    with target_server() as target:
        _attack, rows = run(
            client, vault, target=target,
            template     = template('/redirect?to=§x§'),
            payload_sets = [values(f'{target.origin}/landed', 'http://evil.example/')],
            options      = {'follow_redirects': True, 'rate': 50},
        )

        paths = target.paths()

    assert rows[0]['status_code'] == 200 and rows[0]['error'] is None
    assert rows[1]['status_code'] is None and rows[1]['sent'] and rows[1]['error'].startswith('Out of scope: evil.example')
    assert paths.count('/landed') == 1


def test_upstream_tls_policy_applies_like_replay(client: TestClient, vault: dict) -> None:
    """
    A self-signed upstream fails verification with the proxy's message and
    is not retried; with a host exception the same attack succeeds.
    """

    with tls_server() as server:
        fields = {
            'scheme':       'https',
            'host':         '127.0.0.1',
            'port':         server.port,
            'template':     'GET /§t§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
            'payload_sets': [values('t')],
            'options':      {'retries': 3},
        }

        _attack, refused = run(client, vault, **fields)
        client.put('/api/v1/proxy/tls', json={'insecure_hosts': ['127.0.0.1']})
        _attack, passed = run(client, vault, **fields)

        received = list(server.received)

    assert refused[0]['error'].startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.') and refused[0]['attempts'] == 1
    assert passed[0]['status_code'] == 200 and passed[0]['error'] is None
    assert received == ['/t']


def test_processing_failures_are_results_not_requests(client: TestClient, vault: dict) -> None:
    """
    A payload whose processing fails is recorded with the error and not
    sent; the others are.
    """

    with target_server() as target:
        attack, rows = run(
            client, vault, target=target,
            template     = template('/p/§x§'),
            payload_sets = [values('YQ==', '!!!', processing=[{'op': 'base64_decode'}])],
            options      = {'rate': 50},
        )

        paths = target.paths()

    assert attack['errors'] == 1 and paths == ['/p/a']
    assert rows[1]['sent'] is False and 'base64_decode' in rows[1]['error']


def test_events_carry_counts_never_payloads(client: TestClient, vault: dict) -> None:
    """
    `attack.updated` announces the lifecycle and progress with the rate,
    at most once per EVENT_INTERVAL however long the run takes; `attack.results` counts every stored result; no event
    carries a payload.
    """

    subscription = client.app.state.container.bus.subscribe()
    started = time.monotonic()

    with target_server() as target:
        attack, rows = run(
            client, vault, target=target,
            template     = template('/e/§x§'),
            payload_sets = [values(*[f'zz-payload-{index}' for index in range(30)])],
            options      = {'rate': 40, 'concurrency': 4},
        )

    elapsed = time.monotonic() - started

    seen = [event for event in events(client, subscription) if event['type'].startswith('attack.')]
    subscription.close()

    updates = [event['data'] for event in seen if event['type'] == 'attack.updated']
    batches = [event['data'] for event in seen if event['type'] == 'attack.results']
    progress = [update for update in updates if update['action'] == 'progress']

    assert [update['action'] for update in updates if update['action'] != 'progress'] == ['created', 'started', 'completed']
    assert 1 <= len(progress) <= elapsed / EVENT_INTERVAL + 1 and all(update['attack']['rate'] is not None for update in progress)
    assert sum(batch['added'] for batch in batches) == 30 and batches[-1]['sent'] == 30 and len(rows) == 30
    assert {event['vault_id'] for event in seen} == {vault['id']} and attack['sent'] == 30
    assert 'zz-payload' not in str(seen)


def test_repeated_auth_failures_pause_the_attack(client: TestClient, vault: dict) -> None:
    """
    Answers in a row that refuse the session pause the attack with the
    reason, instead of sending the rest blindly.
    """

    with target_server() as target:
        attack, rows = run(
            client, vault, target=target,
            template     = template('/status/§x§'),
            payload_sets = [values(*(['401'] * 8))],
            options      = {'rate': 50, 'concurrency': 1, 'auth_failures': 3},
        )

    assert attack['status'] == 'paused', attack
    assert 'session is not accepted' in (attack['error'] or '')
    assert 3 <= len(rows) < 8


def test_baseline_original_request_is_sent_first_and_kept_separate(client: TestClient, vault: dict) -> None:
    """
    With the baseline option on, the template with its base values is sent
    first and stored as the "Original" row: it reaches the target, is
    returned as `original`, is read from `/results/original`, and counts
    in no result counter nor in the paged results.
    """

    with target_server() as target:
        attack = create(
            client, vault['id'], target=target,
            template     = template('/echo/§a§'),
            payload_sets = [values('one', 'twenty-two')],
            options      = {'rate': 50, 'baseline': True},
        )
        action(client, vault['id'], attack['id'], 'start')
        done = finished(client, vault['id'], attack['id'])

        paths = sorted(target.paths())
        rows = results(client, vault['id'], attack['id'])
        page = client.get(f"{attacks_url(vault['id'])}/{attack['id']}/results", params={'limit': 1000}).json()
        original = client.get(f"{attacks_url(vault['id'])}/{attack['id']}/results/original")

    assert done['status'] == 'completed' and (done['total'], done['sent']) == (2, 2)
    assert paths == ['/echo/a', '/echo/one', '/echo/twenty-two']
    assert [row['index'] for row in rows] == [0, 1]
    assert page['original'] is not None and page['original']['index'] == -1 and page['original']['url'].endswith('/echo/a')
    assert original.status_code == 200 and original.json()['url'].endswith('/echo/a')


def test_baseline_is_left_off_when_positions_have_no_base(client: TestClient, vault: dict) -> None:
    """
    An empty insertion point has no base value, so no baseline is sent and
    there is no "Original" row.
    """

    with target_server() as target:
        attack = create(
            client, vault['id'], target=target,
            template     = template('/echo/§§'),
            payload_sets = [values('one', 'two')],
            options      = {'rate': 50, 'baseline': True},
        )
        action(client, vault['id'], attack['id'], 'start')
        done = finished(client, vault['id'], attack['id'])

        page = client.get(f"{attacks_url(vault['id'])}/{attack['id']}/results", params={'limit': 1000}).json()
        original = client.get(f"{attacks_url(vault['id'])}/{attack['id']}/results/original")

    assert done['status'] == 'completed' and done['sent'] == 2
    assert page['original'] is None and original.status_code == 404
