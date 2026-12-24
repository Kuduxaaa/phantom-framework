"""
Intercept tests: hold, edit, forward and drop through the running proxy,
over plain HTTP and inside an HTTPS (CONNECT) tunnel.
"""

import json
import threading
import time

from concurrent.futures import Future, ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, Iterator, List, Optional

import httpx
import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.certs import CertManager
from tests.conftest import free_port
from tests.test_proxy_settings import build_client


class EchoHandler(BaseHTTPRequestHandler):
    """
    Answers every request with a JSON description of what it received.
    """

    protocol_version = 'HTTP/1.1'

    def _body(self) -> bytes:
        """
        Read the request body, chunked or by Content-Length.
        """

        if 'chunked' in self.headers.get('Transfer-Encoding', '').lower():
            data = b''

            while True:
                size = int(self.rfile.readline().split(b';', 1)[0].strip(), 16)

                if size == 0:
                    while self.rfile.readline() not in (b'\r\n', b''):
                        pass

                    return data

                data += self.rfile.read(size)
                self.rfile.read(2)

        return self.rfile.read(int(self.headers.get('Content-Length') or 0))

    def _respond(self) -> None:
        """
        Record the request and echo it back.
        """

        record = {
            'method':  self.command,
            'path':    self.path,
            'headers': [[name, value] for name, value in self.headers.items()],
            'body':    self._body().decode('latin-1'),
        }

        self.server.received.append(record)
        payload = json.dumps(record).encode()

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _respond
    do_POST = _respond
    do_PUT = _respond

    def log_message(self, *_args) -> None:
        """
        Keep test output quiet.
        """


class EchoServer:
    """
    A running echo server.

    Attributes:
        url: Base URL.
        received: Requests it received.
        ca_file: CA certificate that signed the server certificate (TLS only).
    """

    def __init__(self, url: str, received: List[dict], ca_file: Optional[str] = None):
        self.url = url
        self.received = received
        self.ca_file = ca_file


def _serve(certs: Optional[CertManager] = None) -> Iterator[EchoServer]:
    """
    Run an echo server, optionally behind TLS.

    Args:
        certs: Certificate manager providing the server certificate.

    Yields:
        EchoServer.
    """

    server = ThreadingHTTPServer(('127.0.0.1', 0), EchoHandler)
    server.received = []
    scheme = 'http'

    if certs is not None:
        server.socket = certs.get_context('127.0.0.1').wrap_socket(server.socket, server_side=True)
        scheme = 'https'

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        ca_file = certs.ca_cert_path if certs is not None else None

        yield EchoServer(f'{scheme}://127.0.0.1:{server.server_address[1]}', server.received, ca_file)

    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def echo() -> Iterator[EchoServer]:
    """
    Plain HTTP echo server.
    """

    yield from _serve()


@pytest.fixture
def tls_echo(tmp_path: Path) -> Iterator[EchoServer]:
    """
    HTTPS echo server with a certificate from a throwaway CA.
    """

    yield from _serve(CertManager(str(tmp_path / 'echo-ca')))


@pytest.fixture
def pool() -> Iterator[ThreadPoolExecutor]:
    """
    Threads acting as the browser while the test drives the API.
    """

    executor = ThreadPoolExecutor(max_workers=4)

    try:
        yield executor

    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def trust(client: TestClient, server: EchoServer) -> None:
    """
    Trust the CA of a TLS echo server for upstream verification.

    Args:
        client: Application client.
        server: TLS echo server.
    """

    response = client.put('/api/v1/proxy/tls', json={'ca_bundle': server.ca_file})

    assert response.status_code == 200, response.text


def browse(pool: ThreadPoolExecutor, settings: Settings, method: str, url: str, **kwargs) -> Future:
    """
    Send a request through the proxy in the background.

    Args:
        pool: Executor.
        settings: Settings with the proxy port.
        method: HTTP method.
        url: Target URL.
        **kwargs: Extra httpx request arguments.

    Returns:
        Future resolving to the httpx response.
    """

    def send() -> httpx.Response:
        """
        Perform the request.
        """

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=False, timeout=30, trust_env=False) as browser:
            return browser.request(method, url, **kwargs)

    return pool.submit(send)


def wait_until(check: Callable[[], object], timeout: float = 10.0) -> object:
    """
    Poll until a check returns something truthy.

    Args:
        check: Callable to poll.
        timeout: Seconds before failing.

    Returns:
        The truthy value.
    """

    deadline = time.time() + timeout

    while time.time() < deadline:
        value = check()

        if value:
            return value

        time.sleep(0.05)

    raise AssertionError('Condition not met in time')


def held(client: TestClient, count: int = 1) -> List[dict]:
    """
    Wait until a number of messages is held.

    Args:
        client: API client.
        count: Expected number of held messages.

    Returns:
        Held item summaries.
    """

    return wait_until(lambda: (lambda items: items if len(items) >= count else None)(
        client.get('/api/v1/proxy/intercept').json()['held']
    ))


def latest_flow(client: TestClient, count: int = 1) -> dict:
    """
    Wait for stored flows and return the newest one.

    Args:
        client: API client.
        count: Number of flows to wait for.

    Returns:
        The newest flow summary.
    """

    flows = wait_until(lambda: (lambda rows: rows if len(rows) >= count else None)(
        client.get('/api/v1/flows').json()
    ))

    return flows[0]


def start(client: TestClient, workspace: dict, **options) -> dict:
    """
    Start the proxy and switch interception on.

    Args:
        client: API client.
        workspace: Capture workspace.
        **options: Intercept options.

    Returns:
        Intercept state.
    """

    assert client.post('/api/v1/proxy/start', json={}).json()['running'] is True

    response = client.put('/api/v1/proxy/intercept', json={'enabled': True, **options})
    assert response.status_code == 200

    return response.json()


def header(headers: List[List[str]], name: str) -> Optional[str]:
    """
    First header value by name.
    """

    return next((value for key, value in headers if key.lower() == name), None)


def test_state_defaults_validation_and_persistence(settings: Settings) -> None:
    """
    Options default sensibly, are validated and persisted; the switch is
    never persisted.
    """

    with build_client(settings) as client:
        state = client.get('/api/v1/proxy/intercept').json()

        assert state == {
            'enabled':       False,
            'requests':      True,
            'responses':     False,
            'in_scope_only': True,
            'block_out_of_scope': False,
            'timeout':       300.0,
            'rules':         [],
            'held':          [],
        }

        assert client.put('/api/v1/proxy/intercept', json={'requests': 'maybe'}).status_code == 422
        assert client.put('/api/v1/proxy/intercept', json={'bogus': True}).status_code == 422

        updated = client.put('/api/v1/proxy/intercept', json={'enabled': True, 'responses': True}).json()

        assert updated['enabled'] is True
        assert updated['responses'] is True

        status = client.get('/api/v1/proxy/status').json()

        assert status['intercepting'] is True
        assert status['held'] == 0

        assert client.get('/api/v1/proxy/intercept/items/1').status_code == 404
        assert client.post('/api/v1/proxy/intercept/items/1/forward').status_code == 404

    with build_client(settings, create_schema=False) as client:
        state = client.get('/api/v1/proxy/intercept').json()

        assert state['enabled'] is False
        assert state['responses'] is True


def test_forward_edited_request(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A held request is edited and forwarded; the server receives the edit
    and history records what was sent.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'POST', f'{echo.url}/submit', content=b'original', headers={'X-Test': 'a'})
    item = held(client)[0]

    assert item['direction'] == 'request'
    assert item['method'] == 'POST'
    assert item['in_scope'] is True
    assert item['body_editable'] is True
    assert client.get('/api/v1/proxy/status').json()['held'] == 1

    detail = client.get(f'/api/v1/proxy/intercept/items/{item["id"]}').json()

    assert detail['raw_body'] == {'encoding': 'utf-8', 'content': 'original', 'size': 8}
    assert header(detail['headers'], 'x-test') == 'a'

    headers = [[name, 'edited' if name.lower() == 'x-test' else value] for name, value in detail['headers']]

    released = client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward', json={
        'headers': headers,
        'body':    'edited body',
    }).json()

    assert released['decision'] == 'forward'
    assert released['reason'] == 'user'
    assert released['edited'] is True

    echoed = pending.result(timeout=10).json()

    assert header(echoed['headers'], 'x-test') == 'edited'
    assert header(echoed['headers'], 'content-length') == '11'
    assert echoed['body'] == 'edited body'

    assert client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward').status_code == 409
    assert client.get(f'/api/v1/proxy/intercept/items/{item["id"]}').status_code == 404
    assert client.post('/api/v1/proxy/intercept/items/9999/drop').status_code == 404

    flow = latest_flow(client)

    assert flow['intercepted'] is True
    assert flow['edited'] is True

    stored = client.get(f'/api/v1/flows/{flow["id"]}').json()

    assert stored['request_body']['content'] == 'edited body'
    assert header(stored['request_headers'], 'x-test') == 'edited'


def test_forward_unchanged_is_not_edited(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Forwarding without changes (or with identical values) is not an edit.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'GET', f'{echo.url}/same')
    item = held(client)[0]

    released = client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward', json={'method': 'GET'}).json()

    assert released['edited'] is False
    assert pending.result(timeout=10).status_code == 200

    flow = latest_flow(client)

    assert flow['intercepted'] is True
    assert flow['edited'] is False


def test_edit_validation(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Edits that do not fit the message are rejected and leave it held.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'GET', f'{echo.url}/validate')
    item_id = held(client)[0]['id']
    forward = f'/api/v1/proxy/intercept/items/{item_id}/forward'

    assert client.post(forward, json={'status_code': 500}).status_code == 422
    assert client.post(forward, json={'url': 'ftp://example.com/'}).status_code == 422
    assert client.post(forward, json={'body': '!!', 'body_encoding': 'base64'}).status_code == 422
    assert client.post(forward, json={'headers': [['Bad Name', 'x']]}).status_code == 422
    assert client.post(forward, json={'headers': [['X-Inject', 'a\r\nB: c']]}).status_code == 422

    assert client.post(forward, json={'url': f'{echo.url}/moved?x=1'}).status_code == 200
    assert pending.result(timeout=10).json()['path'] == '/moved?x=1'


def test_hold_and_edit_response(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A held response is edited before it reaches the client.
    """

    start(client, workspace, requests=False, responses=True)

    pending = browse(pool, settings, 'GET', f'{echo.url}/page')
    item = held(client)[0]

    assert item['direction'] == 'response'
    assert item['status_code'] == 200

    detail = client.get(f'/api/v1/proxy/intercept/items/{item["id"]}').json()

    assert detail['reason'] == 'OK'
    assert json.loads(detail['raw_body']['content'])['path'] == '/page'

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward', json={
        'status_code': 201,
        'reason':      'Created',
        'body':        'patched',
    })

    response = pending.result(timeout=10)

    assert response.status_code == 201
    assert response.text == 'patched'

    flow = latest_flow(client)

    assert flow['status_code'] == 201
    assert flow['edited'] is True


def test_drop_request_and_response(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A dropped request never reaches the server; a dropped response never
    reaches the client. Both are recorded with the drop as error.
    """

    start(client, workspace, responses=True)

    pending = browse(pool, settings, 'GET', f'{echo.url}/drop-me')
    item = held(client)[0]

    assert client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/drop').json()['decision'] == 'drop'
    assert pending.result(timeout=10).status_code == 502
    assert echo.received == []

    flow = latest_flow(client)

    assert flow['error'] == 'Dropped in intercept'
    assert flow['status_code'] is None
    assert flow['intercepted'] is True

    client.put('/api/v1/proxy/intercept', json={'requests': False})

    pending = browse(pool, settings, 'GET', f'{echo.url}/drop-response')
    item = held(client)[0]

    assert item['direction'] == 'response'

    client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/drop')

    assert pending.result(timeout=10).status_code == 502
    assert len(echo.received) == 1

    flow = latest_flow(client, count=2)

    assert flow['error'] == 'Dropped in intercept'
    assert flow['status_code'] == 200


def test_in_scope_only_skips_out_of_scope_hosts(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    With in_scope_only, out-of-scope hosts pass through without holding.
    """

    start(client, workspace)

    out_of_scope = echo.url.replace('127.0.0.1', 'localhost')

    assert browse(pool, settings, 'GET', f'{out_of_scope}/free').result(timeout=10).status_code == 200
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []

    flow = latest_flow(client)

    assert flow['in_scope'] is False
    assert flow['intercepted'] is False

    client.put('/api/v1/proxy/intercept', json={'in_scope_only': False})

    pending = browse(pool, settings, 'GET', f'{out_of_scope}/held')
    item = held(client)[0]

    assert item['in_scope'] is False

    client.post('/api/v1/proxy/intercept/release')

    assert pending.result(timeout=10).status_code == 200


def test_disabling_releases_held_messages(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Turning interception off forwards everything held, unchanged, and is
    announced on the event bus that feeds the realtime channel.
    """

    start(client, workspace)

    subscription = client.app.state.container.bus.subscribe()

    first = browse(pool, settings, 'GET', f'{echo.url}/one')
    second = browse(pool, settings, 'GET', f'{echo.url}/two')

    held(client, count=2)

    state = client.put('/api/v1/proxy/intercept', json={'enabled': False}).json()

    assert state['enabled'] is False
    assert state['held'] == []
    assert first.result(timeout=10).status_code == 200
    assert second.result(timeout=10).status_code == 200

    async def drain() -> List[dict]:
        """
        Collect the events published so far.
        """

        events = []

        while not subscription._queue.empty():
            events.append(subscription._queue.get_nowait().to_message())

        return events

    seen = client.portal.call(drain)
    subscription.close()

    held_events = [message for message in seen if message['type'] == 'intercept.held']
    released_events = [message for message in seen if message['type'] == 'intercept.released']

    assert len(held_events) == 2
    assert {event['data']['reason'] for event in released_events} == {'disabled'}
    assert {event['data']['decision'] for event in released_events} == {'forward'}
    assert any(message['type'] == 'proxy.status' and message['data']['held'] == 2 for message in seen)
    assert sorted(record['path'] for record in echo.received) == ['/one', '/two']


def test_hold_timeout_forwards_unchanged(
    tmp_path: Path,
    echo:     EchoServer,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A message nobody decides on is forwarded unchanged after the timeout.
    """

    settings = Settings(
        DATABASE_URL            = f'sqlite+aiosqlite:///{(tmp_path / "timeout.db").as_posix()}',
        PROXY_PORT              = free_port(),
        PROXY_CA_DIR            = tmp_path / 'ca',
        PROXY_INTERCEPT_TIMEOUT = 0.5,
    )

    with build_client(settings) as client:
        workspace = client.patch('/api/v1/workspace', json={'name': 'Timeout', 'target_domain': '127.0.0.1'}).json()
        assert start(client, workspace)['timeout'] == 0.5

        began = time.time()
        response = browse(pool, settings, 'GET', f'{echo.url}/slow').result(timeout=10)

        assert response.status_code == 200
        assert time.time() - began >= 0.5
        assert client.get('/api/v1/proxy/intercept').json()['held'] == []

        flow = latest_flow(client)

        assert flow['intercepted'] is True
        assert flow['edited'] is False


def test_stop_releases_held_messages(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Stopping the proxy forwards held messages instead of leaving them hanging.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'GET', f'{echo.url}/stopping')
    held(client)

    assert client.post('/api/v1/proxy/stop').json()['held'] == 0

    pending.exception(timeout=10)

    assert [record['path'] for record in echo.received] == ['/stopping']
    assert client.get('/api/v1/proxy/intercept').json()['held'] == []


def test_tunnel_request_and_response_edits_keep_alive(
    client:   TestClient,
    workspace:    dict,
    tls_echo: EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Inside a CONNECT tunnel, an edited request and an edited response are
    re-framed correctly, so the same connection carries the next exchange.
    """

    trust(client, tls_echo)
    start(client, workspace, responses=True)

    def two_requests() -> List[httpx.Response]:
        """
        Two requests over one kept-alive tunnel.
        """

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=False, timeout=30, trust_env=False) as browser:
            return [
                browser.post(f'{tls_echo.url}/first', content=b'abc'),
                browser.get(f'{tls_echo.url}/second'),
            ]

    pending = pool.submit(two_requests)
    item = held(client)[0]

    assert item['scheme'] == 'https'
    assert item['direction'] == 'request'

    forward = f'/api/v1/proxy/intercept/items/{item["id"]}/forward'

    assert client.post(forward, json={'url': 'https://example.com/first'}).status_code == 422

    client.post(forward, json={'url': f'{tls_echo.url}/rewritten?x=1', 'body': 'longer body'})

    response_item = held(client)[0]

    assert response_item['direction'] == 'response'
    assert response_item['url'] == f'{tls_echo.url}/rewritten?x=1'

    client.post(f'/api/v1/proxy/intercept/items/{response_item["id"]}/forward', json={'body': '{"patched": true}'})

    request_item = held(client)[0]
    client.post(f'/api/v1/proxy/intercept/items/{request_item["id"]}/forward')

    response_item = held(client)[0]
    client.post(f'/api/v1/proxy/intercept/items/{response_item["id"]}/forward')

    first, second = pending.result(timeout=10)

    assert first.json() == {'patched': True}
    assert second.json()['path'] == '/second'
    assert tls_echo.received[0]['path'] == '/rewritten?x=1'
    assert tls_echo.received[0]['body'] == 'longer body'

    flow = latest_flow(client, count=2)

    assert flow['path'] == '/second'
    assert flow['intercepted'] is True
    assert flow['edited'] is False


def test_large_tunnel_bodies_are_held_headers_only(
    tmp_path: Path,
    tls_echo: EchoServer,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A body larger than the body limit is held with its first part only:
    the body cannot be edited, headers can, and the full body is relayed
    in its original framing (Content-Length and chunked).
    """

    settings = Settings(
        DATABASE_URL     = f'sqlite+aiosqlite:///{(tmp_path / "large.db").as_posix()}',
        PROXY_PORT       = free_port(),
        PROXY_CA_DIR     = tmp_path / 'ca',
        PROXY_BODY_LIMIT = 16,
    )

    payload = b'x' * 100

    def chunks() -> Iterator[bytes]:
        """
        Body sent with Transfer-Encoding: chunked.
        """

        for _ in range(10):
            yield b'y' * 10

    with build_client(settings) as client:
        workspace = client.patch('/api/v1/workspace', json={'name': 'Large', 'target_domain': '127.0.0.1'}).json()
        trust(client, tls_echo)
        start(client, workspace)

        pending = browse(pool, settings, 'POST', f'{tls_echo.url}/upload', content=payload)
        item = held(client)[0]

        assert item['body_editable'] is False
        assert item['body_size'] == 100

        detail = client.get(f'/api/v1/proxy/intercept/items/{item["id"]}').json()

        assert detail['raw_body'] is None
        assert detail['body']['truncated'] is True

        forward = f'/api/v1/proxy/intercept/items/{item["id"]}/forward'

        assert client.post(forward, json={'body': 'small'}).status_code == 422

        client.post(forward, json={'headers': detail['headers'] + [['X-Added', '1']]})

        echoed = pending.result(timeout=10).json()

        assert echoed['body'] == payload.decode()
        assert header(echoed['headers'], 'x-added') == '1'

        pending = browse(pool, settings, 'POST', f'{tls_echo.url}/stream', content=chunks())
        item = held(client)[0]

        assert item['body_editable'] is False

        client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward')

        assert pending.result(timeout=10).json()['body'] == 'y' * 100


def test_two_decisions_on_one_message_race_safely(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    Two decisions arriving together: exactly one applies, the other is a
    conflict, and the request is relayed once.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'GET', f'{echo.url}/race')
    item = held(client)[0]
    url = f'/api/v1/proxy/intercept/items/{item["id"]}'

    first = pool.submit(lambda: client.post(f'{url}/forward', json={}))
    second = pool.submit(lambda: client.post(f'{url}/drop'))
    statuses = sorted([first.result(timeout=10).status_code, second.result(timeout=10).status_code])

    assert statuses[0] == 200 and statuses[1] in (404, 409)
    assert pending.result(timeout=10).status_code in (200, 502)


def test_a_client_that_gives_up_releases_its_message(
    client:   TestClient,
    workspace:    dict,
    echo:     EchoServer,
    settings: Settings,
    pool:     ThreadPoolExecutor,
) -> None:
    """
    A browser that disconnects while its request is held takes the
    message out of the queue; deciding it afterwards changes nothing.
    """

    start(client, workspace)

    pending = browse(pool, settings, 'GET', f'{echo.url}/gone', timeout=1.5)
    item = held(client)[0]

    try:
        pending.result(timeout=10)

    except httpx.HTTPError:
        pass

    wait_until(lambda: not client.get('/api/v1/proxy/intercept').json()['held'] or None)

    assert client.post(f'/api/v1/proxy/intercept/items/{item["id"]}/forward', json={}).status_code in (404, 409)
