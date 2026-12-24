"""
Bounded buffering: the per-body limit setting and the shared memory budget
of captured bodies, alone and under concurrent large responses through
the running proxy.
"""

import gc

from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.capture.limits import MIB
from app.core.proxy.capture import BodyBuffer
from app.core.proxy.capture_budget import MemoryBudget
from tests.capture_support import API, payload, put_capture, sized_server, start_proxy, stored_flows, through_proxy
from tests.test_proxy_intercept import wait_until


def test_buffer_stops_for_good_when_the_budget_runs_out() -> None:
    """
    A buffer keeps what the budget grants, is flagged, never resumes
    (no gap in the stored prefix) and returns its bytes on release.
    """

    budget = MemoryBudget(10)
    first = BodyBuffer(100, budget)
    second = BodyBuffer(100, budget)

    first.feed(b'abcdef')
    second.feed(b'0123456')

    assert first.getvalue() == b'abcdef' and not first.truncated
    assert second.getvalue() == b'0123' and second.truncated and second.budget_truncated
    assert budget.used == 10 and budget.truncations == 1

    first.release()
    second.feed(b'789')

    assert second.getvalue() == b'0123' and second.size == 10
    assert budget.used == 4

    second.release()
    second.release()

    assert budget.used == 0


def test_a_lost_buffer_returns_its_reservation() -> None:
    """
    A buffer dropped without release (an exchange that ended on an
    unexpected path) gives its bytes back when it is collected.
    """

    budget = MemoryBudget(1000)
    buffer = BodyBuffer(1000, budget)
    buffer.feed(b'x' * 300)

    assert budget.used == 300

    del buffer
    gc.collect()

    assert budget.used == 0


def test_body_limit_setting_applies_to_capture_and_replay(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    `max_body_bytes` replaces PROXY_BODY_LIMIT for proxied and replayed
    flows; the original size and the truncation are recorded.
    """

    defaults = client.get(f'{API}/proxy/capture').json()

    assert defaults['max_body_bytes'] == settings.PROXY_BODY_LIMIT == defaults['default_max_body_bytes']
    assert defaults['memory_budget_bytes'] == 128 * MIB

    assert put_capture(client, max_body_bytes=2048)['max_body_bytes'] == 2048
    assert client.put(f'{API}/proxy/capture', json={'max_body_bytes': 100}).status_code == 422
    assert client.put(f'{API}/proxy/capture', json={'max_body_bytes': 4 * MIB, 'memory_budget_bytes': 2 * MIB}).status_code == 422

    with sized_server() as base:
        start_proxy(client)

        assert through_proxy(settings, f'{base}/bytes/10000').content == payload(10000)

        wait_until(lambda: stored_flows(client))

        replay = client.post(f'{API}/replay', json={'method': 'GET', 'url': f'{base}/bytes/5000'})

        assert replay.status_code == 200, replay.text

    proxied, replayed = stored_flows(client)

    assert proxied.response_body == payload(2048) and proxied.response_size == 10000 and proxied.response_truncated
    assert replayed.response_body == payload(2048) and replayed.response_size == 5000 and replayed.response_truncated


def test_memory_budget_bounds_concurrent_large_bodies(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Six responses of 320 KiB are in flight at once against a 1 MiB
    budget: clients receive every byte, some stored bodies are cut short
    and flagged (as clean prefixes), no stored body exceeds the per-body
    limit, and the budget is fully returned afterwards.
    """

    size = 320 * 1024
    parties = 6

    put_capture(client, max_body_bytes=512 * 1024, memory_budget_bytes=1 * MIB)
    start_proxy(client)

    with sized_server(parties=parties, split=256 * 1024) as base:
        with ThreadPoolExecutor(max_workers=parties) as pool:
            responses = list(pool.map(lambda index: through_proxy(settings, f'{base}/bytes/{size}?n={index}'), range(parties)))

    assert all(response.content == payload(size) for response in responses)

    flows = wait_until(lambda: (lambda rows: rows if len(rows) == parties else None)(stored_flows(client)))
    cut = [flow for flow in flows if flow.response_truncated]

    assert cut, 'the budget never cut a body'
    assert all(flow.response_size == size for flow in flows)
    assert all(len(flow.response_body or b'') <= 512 * 1024 for flow in flows)
    assert all((flow.response_body or b'') == payload(size)[:len(flow.response_body or b'')] for flow in cut)
    assert sum(len(flow.response_body or b'') for flow in cut) < len(cut) * size

    counters = wait_until(lambda: (lambda data: data if data['buffered_bytes'] == 0 else None)(
        client.get(f'{API}/proxy/capture').json()['counters']
    ))

    assert counters['budget_truncations'] >= len(cut) >= 1


def test_moving_the_listener_keeps_capture_settings(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    The capture settings keep applying after the listener moves: the
    settings object is shared, never replaced.
    """

    proxy = client.app.state.container.proxy
    port = client.get(f'{API}/proxy/settings').json()['port']

    assert client.put(f'{API}/proxy/settings', json={'host': '127.0.0.1', 'port': port}).status_code == 200

    put_capture(client, max_body_bytes=4096)

    assert proxy.capture._settings is proxy._settings and proxy._settings.body_limit == 4096
