"""
Autopilot run lifecycle: starting one composes on the same checks a scan
started by hand goes through (wildcard targets refused, scope checked),
pausing and resuming only act while its scan is still running, stopping
ends it without a report, and a run cannot be deleted while still going.

No model is connected here, so the research stage it appends completes
at once with "model_off", the same as any other scan without one
(`test_scan_research.py::test_research_needs_its_model_while_one_is_connected`);
the research stage itself, with a model, is exercised end to end in
`test_autopilot_e2e.py`.
"""

import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import pytest

from fastapi.testclient import TestClient

from tests.payloads_support import events


RUNS = '/api/v1/autopilot-runs'

TERMINAL = {'completed', 'failed', 'stopped'}


class Slow(BaseHTTPRequestHandler):
    """
    Answers after a short delay, so a scan driven against it is still
    running long enough to pause or stop. Once a test waits for the run to
    end, nothing needs the delay any more.
    """

    delay = 0.2

    def do_GET(self) -> None:
        time.sleep(Slow.delay)

        body = b'<html><body>ok</body></html>'

        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def slow_server(monkeypatch: pytest.MonkeyPatch) -> Iterator[ThreadingHTTPServer]:
    monkeypatch.setattr(Slow, 'delay', Slow.delay)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Slow)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield server

    finally:
        server.shutdown()
        server.server_close()


def target(client: TestClient, identifier: str = '127.0.0.1') -> int:
    created = client.post('/api/v1/targets', json={'identifier': identifier})

    assert created.status_code in (200, 201), created.text

    return created.json()['id']


def start(client: TestClient, server: ThreadingHTTPServer, **fields: object) -> dict:
    started = client.post(RUNS, json={'target_id': target(client), 'url': f'http://127.0.0.1:{server.server_address[1]}/', **fields})

    assert started.status_code == 202, started.text

    return started.json()


def wait(client: TestClient, run_id: int, statuses: set = TERMINAL, timeout: float = 120) -> dict:
    if statuses <= TERMINAL:
        Slow.delay = 0

    deadline = time.time() + timeout

    while time.time() < deadline:
        run = client.get(f'{RUNS}/{run_id}').json()

        if run['status'] in statuses:
            return run

        time.sleep(0.05)

    raise AssertionError(f'run did not reach {statuses}: {run["status"]}')


def test_create_appends_research_and_runs_to_a_report(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run = start(client, slow_server, goal='Look at authentication')

    assert run['status'] == 'running' and run['stage'] == 'scan' and run['goal'] == 'Look at authentication'
    assert run['scan_id'] is not None and run['report_id'] is None

    scan = client.get(f'/api/v1/scans/{run["scan_id"]}').json()

    assert 'research' in scan['config']['engines']
    assert scan['config']['research']['unattended'] is True

    finished = wait(client, run['id'])

    assert finished['status'] == 'completed' and finished['stage'] == 'done'
    assert finished['report_id'] is not None
    assert client.get(f'/api/v1/reports/{finished["report_id"]}').status_code == 200


def test_create_can_wait_for_approval_instead_of_running_unattended(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run = start(client, slow_server, unattended=False)

    assert run['unattended'] is False
    assert any('Waiting for your approval' in entry['message'] for entry in run['timeline'])

    scan = client.get(f'/api/v1/scans/{run["scan_id"]}').json()

    assert 'research' in scan['config']['engines']
    assert scan['config']['research']['unattended'] is False

    wait(client, run['id'])


def test_every_autopilot_event_is_flat_not_wrapped(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    """
    Both publishers of `autopilot.updated` — the service, on start, pause,
    resume and stop, and the runtime, on every timeline note and on
    finishing — must agree on one shape: the run itself as the payload,
    the way `scan.updated` does, not `{action, run}`.
    """

    subscription = client.app.state.container.bus.subscribe()
    run_id = start(client, slow_server, goal='Look at authentication')['id']

    wait(client, run_id)

    seen = [event for event in events(client, subscription) if event['type'] == 'autopilot.updated']
    subscription.close()

    assert len(seen) >= 2, 'expected events from both the service and the runtime'
    assert all('id' in event['data'] and 'action' not in event['data'] for event in seen)
    assert any(event['data']['id'] == run_id and event['data']['status'] == 'completed' for event in seen)


def test_create_refuses_a_wildcard_target(client: TestClient, workspace: dict) -> None:
    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['example.test', '*.example.test'], 'out': []}})
    wildcard = target(client, '*.example.test')
    started = client.post(RUNS, json={'target_id': wildcard})

    assert started.status_code == 409, started.text


def test_create_rejects_a_missing_target(client: TestClient, workspace: dict) -> None:
    started = client.post(RUNS, json={'target_id': 999999})

    assert started.status_code == 404, started.text


def test_redirect_changes_the_goal_and_asks_it_to_be_told_again(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run_id = start(client, slow_server, goal='Look at authentication')['id']

    redirected = client.post(f'{RUNS}/{run_id}/goal', json={'goal': 'Look at IDOR instead'})

    assert redirected.status_code == 200, redirected.text
    body = redirected.json()

    assert body['goal'] == 'Look at IDOR instead' and body['goal_applied'] is False
    assert client.get(f'{RUNS}/{run_id}').json()['goal'] == 'Look at IDOR instead'

    cleared = client.post(f'{RUNS}/{run_id}/goal', json={})

    assert cleared.json()['goal'] is None and cleared.json()['goal_applied'] is False

    wait(client, run_id)


def test_redirect_guards_its_state_the_same_as_pause_and_resume(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run_id = start(client, slow_server)['id']
    client.post(f'{RUNS}/{run_id}/stop')
    wait(client, run_id)

    refused = client.post(f'{RUNS}/{run_id}/goal', json={'goal': 'Too late'})

    assert refused.status_code == 409, refused.text


def test_redirecting_a_missing_run_is_a_404(client: TestClient, workspace: dict) -> None:
    missing = client.post(f'{RUNS}/999999/goal', json={'goal': 'Anything'})

    assert missing.status_code == 404, missing.text


def wait_for_its_scan(client: TestClient, run: dict) -> None:
    """
    A new run's scan is queued for a moment, and only a running one can be
    paused.
    """

    deadline = time.time() + 30

    while client.get(f'/api/v1/scans/{run["scan_id"]}').json()['status'] != 'running':
        assert time.time() < deadline, 'the scan did not start'

        time.sleep(0.02)


def test_pause_and_resume_guard_their_states(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run = start(client, slow_server)
    run_id = run['id']
    wait_for_its_scan(client, run)

    assert client.post(f'{RUNS}/{run_id}/pause').json()['status'] == 'paused'
    assert client.get(f'{RUNS}/{run_id}').json()['status'] == 'paused'
    assert client.post(f'{RUNS}/{run_id}/pause').status_code == 409
    assert client.post(f'{RUNS}/{run_id}/resume').json()['status'] == 'running'
    assert client.post(f'{RUNS}/{run_id}/resume').status_code == 409

    finished = wait(client, run_id)

    assert finished['status'] == 'completed'
    assert client.post(f'{RUNS}/{run_id}/pause').status_code == 409
    assert client.post(f'{RUNS}/{run_id}/resume').status_code == 409
    assert client.post(f'{RUNS}/{run_id}/stop').status_code == 409


def test_stop_ends_a_running_run_without_a_report(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run_id = start(client, slow_server)['id']
    stopped = client.post(f'{RUNS}/{run_id}/stop')

    assert stopped.status_code == 200, stopped.text
    body = stopped.json()

    assert body['status'] == 'stopped' and body['report_id'] is None
    assert client.get(f'/api/v1/scans/{body["scan_id"]}').json()['status'] == 'cancelled'


def test_delete_requires_the_run_to_be_finished(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    run_id = start(client, slow_server)['id']

    assert client.delete(f'{RUNS}/{run_id}').status_code == 409
    client.post(f'{RUNS}/{run_id}/stop')
    wait(client, run_id)

    assert client.delete(f'{RUNS}/{run_id}').status_code == 204
    assert client.get(f'{RUNS}/{run_id}').status_code == 404


def test_list_filters_by_target(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    mine = start(client, slow_server)['id']
    wait(client, mine)

    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['127.0.0.1', '127.0.0.2'], 'out': []}})
    other = target(client, '127.0.0.2')

    assert [run['id'] for run in client.get(RUNS).json()] == [mine]
    assert [run['id'] for run in client.get(RUNS, params={'target_id': other}).json()] == []
