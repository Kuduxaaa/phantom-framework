"""
Pausing and resuming scans: a paused scan stops sending requests and
keeps its place, then finishes after a resume, or is cancelled while
paused.
"""

import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, List

import pytest

from fastapi.testclient import TestClient


TERMINAL = {'completed', 'failed', 'cancelled'}


class Slow(BaseHTTPRequestHandler):
    """
    Answers every request after a short delay and counts it.
    """

    def do_GET(self) -> None:
        self.server.hits.append(self.path)
        time.sleep(0.15)

        body = b'<html><body>ok</body></html>'

        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def slow_server() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), Slow)
    server.hits = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield server

    finally:
        server.shutdown()
        server.server_close()


def wait(client: TestClient, path: str, statuses: set, seconds: float = 60) -> dict:
    deadline = time.time() + seconds

    while time.time() < deadline:
        scan = client.get(path).json()

        if scan['status'] in statuses:
            return scan

        time.sleep(0.05)

    raise AssertionError(f'scan did not reach {statuses}: {scan["status"]}')


def start_scan(client: TestClient, workspace: dict, server: ThreadingHTTPServer) -> str:
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    created = client.post('/api/v1/scans', json={
        'target_id': target['id'],
        'url':       f'http://127.0.0.1:{server.server_address[1]}/',
        'config':    {'signatures': {'tags': ['xss', 'sqli']}},
    })

    assert created.status_code == 202, created.text

    return f'/api/v1/scans/{created.json()["id"]}'


def test_pause_stops_requests_and_resume_finishes(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    """
    After a pause no new request leaves (one already sent may finish);
    after a resume the scan completes.
    """

    path = start_scan(client, workspace, slow_server)
    wait(client, path, {'running'})

    deadline = time.time() + 30

    while not slow_server.hits and time.time() < deadline:
        time.sleep(0.02)

    paused = client.post(f'{path}/pause')

    assert paused.status_code == 200, paused.text
    assert paused.json()['status'] == 'paused'

    time.sleep(0.4)
    before: List[str] = list(slow_server.hits)
    time.sleep(1.0)

    assert slow_server.hits == before
    assert client.get(path).json()['status'] == 'paused'
    assert client.post(f'{path}/pause').status_code == 200

    resumed = client.post(f'{path}/resume')

    assert resumed.status_code == 200
    assert resumed.json()['status'] == 'running'

    final = wait(client, path, TERMINAL, 120)

    assert final['status'] == 'completed'
    assert len(slow_server.hits) > len(before)
    assert any(line['text'] == 'Scan paused' for line in final['log'])
    assert any(line['text'] == 'Scan resumed' for line in final['log'])
    assert client.post(f'{path}/resume').status_code == 409


def test_paused_scan_can_be_cancelled(client: TestClient, workspace: dict, slow_server: ThreadingHTTPServer) -> None:
    """
    Cancelling a paused scan ends it as cancelled.
    """

    path = start_scan(client, workspace, slow_server)
    wait(client, path, {'running'})

    assert client.post(f'{path}/pause').json()['status'] == 'paused'
    assert client.post(f'{path}/cancel').status_code == 200
    assert wait(client, path, TERMINAL)['status'] == 'cancelled'


def test_a_pause_tells_the_progress_the_throttle_held_back() -> None:
    """
    Progress events are throttled, so the last one may lag behind; a pause
    sends what is stored, and a step that ends while paused is told at once.
    """

    import asyncio

    from types import SimpleNamespace

    from app.runtime.scan_runner import RunState, ScanRunner

    told: List[tuple] = []

    async def emit(event: str, data: dict) -> None:
        told.append((event, data.get('done')))

    async def nothing(*_args) -> None:
        return None

    async def go() -> None:
        runner = ScanRunner.__new__(ScanRunner)
        runner._bus = SimpleNamespace(emit=emit)
        runner._store_status = runner._log = runner._announce_scan = nothing
        state = RunState(scan_id=1)
        state.scan = SimpleNamespace(pause=lambda: None)
        state.task = asyncio.ensure_future(asyncio.sleep(5))
        runner._states = {1: state}

        for done in range(5):
            await runner._progress(state, 'signature', done, 27)

        assert told == [('scan.progress', 0)]
        assert await runner.pause(1)

        await runner._progress(state, 'signature', 5, 27)
        state.task.cancel()

    asyncio.run(go())

    assert told[1:] == [('scan.progress', 4), ('scan.progress', 5)]
