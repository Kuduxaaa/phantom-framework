"""
Proxy listener settings and body download tests.
"""

import asyncio
import gzip
import socket
import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import brotli
import httpx
import pytest

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.database import build_engine
from app.main import create_app
from tests.conftest import _create_schema, free_port


PAGE = b'<!doctype html><p>compressed page</p>'


class EncodedHandler(BaseHTTPRequestHandler):
    """
    Serves a brotli-encoded HTML page on every GET.
    """

    def do_GET(self) -> None:
        """
        Send the encoded page.
        """

        body = brotli.compress(PAGE)

        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Encoding', 'br')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        """
        Keep test output quiet.
        """


@pytest.fixture
def encoded_server() -> Iterator[str]:
    """
    Local HTTP server answering with Content-Encoding: br.

    Yields:
        Base URL.
    """

    server = ThreadingHTTPServer(('127.0.0.1', 0), EncodedHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'

    finally:
        server.shutdown()
        server.server_close()


def build_client(settings: Settings, create_schema: bool = True) -> TestClient:
    """
    Application client for custom settings.

    Args:
        settings: Settings to run with.
        create_schema: Create the tables first.

    Returns:
        TestClient, not yet entered.
    """

    if create_schema:
        asyncio.run(_create_schema(settings.DATABASE_URL))

    engine = build_engine(settings.DATABASE_URL)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    return TestClient(create_app(settings, factory))


def accepts(port: int) -> bool:
    """
    Whether something listens on a local port.

    Args:
        port: TCP port.

    Returns:
        True when a connection succeeds.
    """

    try:
        socket.create_connection(('127.0.0.1', port), timeout=0.5).close()

        return True

    except OSError:
        return False


def test_settings_report_defaults_and_interfaces(client: TestClient, settings: Settings) -> None:
    """
    GET returns the env defaults, the offered interfaces and exposure.
    """

    data = client.get('/api/v1/proxy/settings').json()
    addresses = [interface['address'] for interface in data['interfaces']]

    assert data['host'] == '127.0.0.1'
    assert data['port'] == settings.PROXY_PORT
    assert data['configurable'] is True
    assert data['exposed'] is False
    assert data['advertise_host'] is None
    assert addresses[0] == '127.0.0.1'
    assert '0.0.0.0' in addresses
    assert all(interface['label'] for interface in data['interfaces'])


def test_settings_reject_unknown_host_and_bad_port(client: TestClient) -> None:
    """
    Only offered interface addresses and valid ports are accepted.
    """

    foreign = client.put('/api/v1/proxy/settings', json={'host': '203.0.113.7', 'port': 8081})
    port_zero = client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': 0})
    port_high = client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': 70000})

    assert foreign.status_code == 422
    assert foreign.json()['error']['code'] == 'invalid_value'
    assert port_zero.status_code == 422
    assert port_high.status_code == 422


def test_settings_are_fixed_when_advertise_host_is_set(tmp_path) -> None:
    """
    A deployment with PROXY_ADVERTISE_HOST (Docker) cannot change the bind.
    """

    settings = Settings(
        DATABASE_URL         = f'sqlite+aiosqlite:///{(tmp_path / "fixed.db").as_posix()}',
        PROXY_HOST           = '0.0.0.0',
        PROXY_PORT           = free_port(),
        PROXY_CA_DIR         = tmp_path / 'ca',
        PROXY_ADVERTISE_HOST = '127.0.0.1',
        PROXY_ADVERTISE_PORT = 18080,
    )

    with build_client(settings) as client:
        data = client.get('/api/v1/proxy/settings').json()
        status = client.get('/api/v1/proxy/status').json()
        response = client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': 9000})

    assert data['configurable'] is False
    assert data['exposed'] is True
    assert (data['advertise_host'], data['advertise_port']) == ('127.0.0.1', 18080)
    assert (status['host'], status['port']) == ('127.0.0.1', 18080)
    assert (status['bind_host'], status['bind_port']) == ('0.0.0.0', settings.PROXY_PORT)
    assert response.status_code == 409
    assert response.json()['error']['code'] == 'invalid_state'


def test_running_listener_moves_and_setting_persists(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Changing the port restarts a running listener on the new port, and the
    saved address is used by the next application start.
    """

    old_port = settings.PROXY_PORT
    new_port = free_port()
    bus = client.app.state.container.bus
    events = []
    emit = bus.emit

    async def record(type: str, data: dict, ) -> None:
        """
        Remember every event, then publish it as usual.
        """

        events.append({'type': type, 'data': data})

        await emit(type, data)

    assert client.post('/api/v1/proxy/start', json={}).json()['running'] is True
    assert accepts(old_port)

    bus.emit = record

    updated = client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': new_port})
    status = client.get('/api/v1/proxy/status').json()

    assert updated.status_code == 200
    assert updated.json()['port'] == new_port
    assert any(event['type'] == 'proxy.status' and event['data']['bind_port'] == new_port for event in events)
    assert status['running'] is True
    assert (status['host'], status['port'], status['bind_port']) == ('127.0.0.1', new_port, new_port)
    assert accepts(new_port)
    assert not accepts(old_port)

    client.post('/api/v1/proxy/stop')

    with build_client(settings, create_schema=False) as restarted:
        assert restarted.get('/api/v1/proxy/settings').json()['port'] == new_port
        assert restarted.get('/api/v1/proxy/status').json()['bind_port'] == new_port


def test_bind_failure_keeps_previous_listener(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Moving to a busy port fails with 503 and leaves the old listener running.
    """

    client.post('/api/v1/proxy/start', json={})

    with socket.socket() as blocker:
        blocker.bind(('127.0.0.1', 0))
        blocker.listen()
        busy_port = blocker.getsockname()[1]

        response = client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': busy_port})

    status = client.get('/api/v1/proxy/status').json()
    saved = client.get('/api/v1/proxy/settings').json()

    assert response.status_code == 503
    assert response.json()['error']['code'] == 'unavailable'
    assert status['running'] is True
    assert status['bind_port'] == settings.PROXY_PORT
    assert saved['port'] == settings.PROXY_PORT
    assert accepts(settings.PROXY_PORT)

    client.post('/api/v1/proxy/stop')


def test_stopped_proxy_starts_on_saved_address(client: TestClient, workspace: dict) -> None:
    """
    A change while stopped is applied on the next start.
    """

    port = free_port()

    assert client.put('/api/v1/proxy/settings', json={'host': '127.0.0.1', 'port': port}).status_code == 200

    status = client.post('/api/v1/proxy/start', json={}).json()

    assert status['bind_port'] == port
    assert accepts(port)

    client.post('/api/v1/proxy/stop')


def test_replay_stores_wire_bytes_and_serves_downloads(client: TestClient, workspace: dict, encoded_server: str) -> None:
    """
    Replayed responses keep their content coding in storage, are decoded
    for display, and can be downloaded raw or decoded when the export
    policy reveals stored bytes.
    """

    client.put('/api/v1/settings/redaction', json={'export': {'mode': 'reveal'}})

    flow = client.post('/api/v1/replay', json={'method': 'GET', 'url': f'{encoded_server}/'}).json()
    body = flow['response_body']

    assert body['content'] == PAGE.decode('utf-8')
    assert body['content_encoding'] == 'br'
    assert body['decoded'] is True
    assert body['kind'] == 'text'
    assert body['mime'] == 'text/html'
    assert body['size'] == len(brotli.compress(PAGE))

    base = f'/api/v1/flows/{flow["id"]}/body'
    raw = client.get(f'{base}/response')
    decoded = client.get(f'{base}/response', params={'decoded': 'true'})

    assert raw.status_code == 200
    assert brotli.decompress(raw.content) == PAGE
    assert raw.headers['content-type'] == 'application/octet-stream'
    assert raw.headers['content-disposition'].startswith('attachment;')
    assert raw.headers['x-content-type-options'] == 'nosniff'
    assert decoded.content == PAGE
    assert decoded.headers['content-type'].startswith('text/html')
    assert decoded.headers['content-disposition'] == f'attachment; filename="flow-{flow["id"]}-response.html"'

    assert client.get(f'{base}/request').status_code == 404
    assert client.get(f'{base}/headers').status_code == 422
    assert client.get('/api/v1/flows/999999/body/response').status_code == 404


def test_captured_gzip_body_stays_raw_in_storage(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Downloads of captured flows return the exact bytes seen on the wire
    when the export policy reveals stored bytes.
    """

    client.put('/api/v1/settings/redaction', json={'export': {'mode': 'reveal'}})

    payload = gzip.compress(b'{"captured": true}')

    class GzipHandler(BaseHTTPRequestHandler):
        """
        Serves a gzip-encoded JSON document.
        """

        def do_GET(self) -> None:
            """
            Send the encoded document.
            """

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Encoding', 'gzip')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args) -> None:
            """
            Keep test output quiet.
            """

    server = ThreadingHTTPServer(('127.0.0.1', 0), GzipHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        client.post('/api/v1/proxy/start', json={})

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}') as browser:
            browser.get(f'http://127.0.0.1:{server.server_address[1]}/doc')

    finally:
        server.shutdown()
        server.server_close()

    flows = []

    for _ in range(50):
        flows = client.get('/api/v1/flows').json()

        if flows:
            break

        time.sleep(0.1)

    detail = client.get(f'/api/v1/flows/{flows[0]["id"]}').json()
    raw = client.get(f'/api/v1/flows/{flows[0]["id"]}/body/response')

    assert detail['response_body']['content'] == '{"captured": true}'
    assert detail['response_body']['mime'] == 'application/json'
    assert raw.content == payload

    client.post('/api/v1/proxy/stop')


def test_a_server_deployment_always_asks_for_the_proxy_password(tmp_path) -> None:
    """
    With PROXY_REQUIRE_AUTH a fixed address still gets
    a password, so a published proxy never relays for strangers; without
    it a fixed Docker address on loopback needs none.
    """

    settings = Settings(
        DATABASE_URL         = f'sqlite+aiosqlite:///{(tmp_path / "server.db").as_posix()}',
        PROXY_HOST           = '0.0.0.0',
        PROXY_PORT           = free_port(),
        PROXY_CA_DIR         = tmp_path / 'ca',
        PROXY_ADVERTISE_HOST = 'phantom.example.com',
        PROXY_ADVERTISE_PORT = 8080,
        PROXY_REQUIRE_AUTH   = True,
    )

    with build_client(settings) as client:
        data = client.get('/api/v1/proxy/settings').json()

    assert data['configurable'] is False
    assert data['proxy_user'] == 'phantom' and len(data['proxy_password'] or '') >= 16
