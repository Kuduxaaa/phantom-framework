"""
Helpers shared by the capture filter, body limit, retention and MCP
capture tests.
"""

import threading

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, List, Optional

import httpx

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.models import ProxyFlow
from tests.annotations_support import workspace_url


API = '/api/v1'

PATTERN = bytes(range(256))


def payload(size: int) -> bytes:
    """
    A recognisable body of a given size (a repeating byte ramp), so a
    stored prefix can be checked for gaps.
    """

    return (PATTERN * (size // len(PATTERN) + 1))[:size]


class SizedHandler(BaseHTTPRequestHandler):
    """
    Answers `/bytes/<n>` with n bytes; with a barrier, sends the first
    `split` bytes, waits for every concurrent request to get that far,
    then sends the rest. Any other path gets a short JSON body.
    """

    protocol_version = 'HTTP/1.1'

    def do_GET(self) -> None:
        """
        Send the body.
        """

        path = self.path.split('?', 1)[0]

        if not path.startswith('/bytes/'):
            body = b'{"ok":true}'

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

            return

        body = payload(int(path.rsplit('/', 1)[1]))
        barrier: Optional[threading.Barrier] = self.server.barrier
        split = self.server.split if barrier is not None else len(body)

        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body[:split])
        self.wfile.flush()

        if barrier is not None:
            try:
                barrier.wait()

            except threading.BrokenBarrierError:
                pass

        self.wfile.write(body[split:])

    def log_message(self, *_args) -> None:
        """
        Keep test output quiet.
        """


@contextmanager
def sized_server(parties: int = 0, split: int = 0) -> Iterator[str]:
    """
    Run a SizedHandler server.

    Args:
        parties: Concurrent requests to hold at the split point (0: none).
        split: Bytes sent before waiting.

    Yields:
        Base URL on 127.0.0.1.
    """

    server = ThreadingHTTPServer(('127.0.0.1', 0), SizedHandler)
    server.barrier = threading.Barrier(parties, timeout=10) if parties else None
    server.split = split
    server.daemon_threads = True

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'

    finally:
        server.shutdown()
        server.server_close()


def through_proxy(settings: Settings, url: str) -> httpx.Response:
    """
    GET a URL through the running proxy.
    """

    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=30, trust_env=False) as browser:
        return browser.get(url)


def start_proxy(client: TestClient, ) -> None:
    """
    Start capturing into a workspace.
    """

    response = client.post(f'{API}/proxy/start', json={})

    assert response.status_code == 200 and response.json()['running'] is True, response.text


def put_capture(client: TestClient, **settings: Any) -> Dict[str, Any]:
    """
    Replace the capture settings; must succeed.
    """

    response = client.put(f'{API}/proxy/capture', json=settings)

    assert response.status_code == 200, response.text

    return response.json()


def stored_flows(client: TestClient, ) -> List[ProxyFlow]:
    """
    A workspace's flows read directly from the database, oldest first.
    """

    async def load() -> List[ProxyFlow]:
        """
        Read in its own unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            result = await session.execute(select(ProxyFlow).order_by(ProxyFlow.id))

            return list(result.scalars().all())

    return client.portal.call(load)


def prune(client: TestClient, **body: Any) -> Dict[str, Any]:
    """
    Prune a workspace; must succeed.
    """

    response = client.post(f'{workspace_url()}/flows/prune', json=body)

    assert response.status_code == 200, response.text

    return response.json()


def days_ago(days: float) -> datetime:
    """
    A UTC time a number of days in the past.
    """

    return datetime.now(timezone.utc) - timedelta(days=days)
