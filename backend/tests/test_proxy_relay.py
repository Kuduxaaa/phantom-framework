"""
The relay inside a tunnel under pressure: bodies go no faster than the
other side takes them, a chunk of any size is passed on in blocks, a
server may refuse an upload before reading it, an exchange that breaks
off is still recorded, and nothing after a malformed body passes for
another request.
"""

import asyncio
import socket
import socketserver
import ssl
import threading
import time

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List

import httpx
import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.constants import BUFFER_SIZE
from app.core.proxy.framing import BufferedBody
from app.core.proxy.handler.bodies import buffer_body, send_body
from app.core.proxy.handler.wire import relay_chunked, relay_length
from tests.capture_support import start_proxy, stored_flows
from tests.test_proxy_intercept import wait_until
from tests.test_websocket_capture import trust_upstream
from tests.tls_server import self_signed_context


CHUNK = 3 * 1024 * 1024

LEFT_OVER: List[bytes] = []


class Awkward(socketserver.StreamRequestHandler):
    """
    `/refuse` answers 413 without reading the body, `/cut` breaks off in
    the middle of its answer, `/chunk` sends one large chunk. `/keep`
    answers after one line of the body and stays open, `/read` never answers; both keep what
    else they were sent in `LEFT_OVER`.
    """

    def handle(self) -> None:
        path = self.rfile.readline().split(b' ')[1]

        while self.rfile.readline() not in (b'\r\n', b''):
            pass

        if path == b'/refuse':
            self.wfile.write(b'HTTP/1.1 413 Too Large\r\nContent-Length: 7\r\n\r\ntoo big')
            time.sleep(3)

        elif path == b'/keep':
            LEFT_OVER.append(self.rfile.readline())
            self.wfile.write(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad')
            LEFT_OVER.append(self.rfile.read())

        elif path == b'/read':
            LEFT_OVER.append(self.rfile.read())

        elif path == b'/cut':
            self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly this')

        else:
            self.wfile.write(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n' % CHUNK + b'c' * CHUNK + b'\r\n0\r\n\r\n')


@pytest.fixture
def awkward(tmp_path: Path) -> Iterator[str]:
    context = self_signed_context(tmp_path)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

        def finish_request(self, request, address) -> None:
            with context.wrap_socket(request, server_side=True) as secured:
                super().finish_request(secured, address)

    with Server(('127.0.0.1', 0), Awkward) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()

        yield f'https://127.0.0.1:{server.server_address[1]}'

        server.shutdown()


@contextmanager
def browser(client: TestClient, settings: Settings) -> Iterator[httpx.Client]:
    trust_upstream(client)
    start_proxy(client)

    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=10, trust_env=False, verify=False) as opened:
        yield opened


def test_a_refused_upload_gets_its_answer(client: TestClient, workspace: dict, settings: Settings, awkward: str) -> None:
    """
    The body is far larger than what fits in the buffers between the two
    sides, and the server never reads it.
    """

    with browser(client, settings) as http:
        started = time.monotonic()
        answer = http.post(f'{awkward}/refuse', content=b'u' * 30_000_000)

    assert answer.status_code == 413 and answer.text == 'too big' and time.monotonic() - started < 3

    [flow] = wait_until(lambda: stored_flows(client))

    assert flow.status_code == 413 and flow.error is None and flow.response_body == b'too big'


def test_an_answer_that_breaks_off_is_recorded(client: TestClient, workspace: dict, settings: Settings, awkward: str) -> None:
    with browser(client, settings) as http, pytest.raises(httpx.HTTPError):
        http.get(f'{awkward}/cut')

    [flow] = wait_until(lambda: stored_flows(client))

    assert flow.status_code == 200 and flow.response_body == b'only this'
    assert flow.error.startswith('Relay interrupted: ')


def test_a_large_chunk_arrives_whole(client: TestClient, workspace: dict, settings: Settings, awkward: str) -> None:
    with browser(client, settings) as http:
        answer = http.get(f'{awkward}/chunk')

    assert answer.content == b'c' * CHUNK


class Slow:
    """
    A destination that notes the most it was given between two drains.
    """

    def __init__(self) -> None:
        self.written = bytearray()
        self.waiting = 0
        self.most = 0

    def write(self, data: bytes) -> None:
        self.written.extend(data)
        self.waiting += len(data)
        self.most = max(self.most, self.waiting)

    def writelines(self, lines: List[bytes]) -> None:
        self.write(b''.join(lines))

    async def drain(self) -> None:
        self.waiting = 0


def source(data: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()

    return reader


async def test_bodies_go_no_faster_than_they_are_taken() -> None:
    chunked = b'%x\r\n' % CHUNK + b'c' * CHUNK + b'\r\n0\r\n\r\n'
    fixed, pieces, seen = Slow(), Slow(), []

    await relay_length(source(b'f' * CHUNK), fixed, CHUNK, lambda _block: None)

    await relay_chunked(source(chunked), pieces, seen.append)

    assert bytes(fixed.written) == b'f' * CHUNK and bytes(pieces.written) == chunked and b''.join(seen) == b'c' * CHUNK
    assert fixed.most <= BUFFER_SIZE and pieces.most <= BUFFER_SIZE + 16


async def test_a_held_body_is_read_only_up_to_the_limit() -> None:
    """
    Also when it is one chunk; released, it arrives as it was.
    """

    sent, seen = Slow(), []
    reader = source(b'5\r\nfirst\r\n%x\r\n' % CHUNK + b'c' * CHUNK + b'\r\n0\r\n\r\n')
    held = await buffer_body(reader, [], 'chunked', 1000)

    assert held == BufferedBody('chunked', b'first' + b'c' * 995, complete=False, remaining=CHUNK - 995)
    assert await send_body(reader, sent, held, None, seen.append) is True
    assert b''.join(seen) == b'first' + b'c' * CHUNK

    again = []

    await relay_chunked(source(bytes(sent.written)), Slow(), again.append)

    assert b''.join(again) == b'first' + b'c' * CHUNK


@contextmanager
def tunnel(client: TestClient, settings: Settings, url: str) -> Iterator[ssl.SSLSocket]:
    """
    A tunnel through the proxy to write raw HTTP into.
    """

    trust_upstream(client)
    start_proxy(client)

    place = httpx.URL(url)

    with socket.create_connection(('127.0.0.1', settings.PROXY_PORT), timeout=10) as plain:
        plain.sendall(f'CONNECT {place.host}:{place.port} HTTP/1.1\r\nHost: {place.host}:{place.port}\r\n\r\n'.encode())

        while not plain.recv(65536).endswith(b'\r\n\r\n'):
            pass

        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE

        with context.wrap_socket(plain) as secure:
            yield secure


def test_what_follows_a_malformed_body_is_not_a_request(client: TestClient, workspace: dict, settings: Settings, awkward: str) -> None:
    LEFT_OVER.clear()

    with tunnel(client, settings, awkward) as raw:
        raw.sendall(b'POST /keep HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nGET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n')
        raw.settimeout(3)

        try:
            while raw.recv(65536):
                pass

        except (TimeoutError, ssl.SSLError):
            pass

    wait_until(lambda: len(LEFT_OVER) == 2)

    assert b'smuggled' not in b''.join(LEFT_OVER)
    assert [flow.path for flow in wait_until(lambda: stored_flows(client))] == ['/keep']


def test_a_client_that_leaves_between_two_chunks_is_recorded(client: TestClient, workspace: dict, settings: Settings, awkward: str) -> None:
    LEFT_OVER.clear()

    with tunnel(client, settings, awkward) as raw:
        raw.sendall(b'POST /read HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n')
        raw.shutdown(socket.SHUT_WR)

        while raw.recv(65536):
            pass

    [flow] = wait_until(lambda: stored_flows(client))

    assert flow.request_body == b'half' and flow.error.startswith('Relay interrupted: ')


@pytest.mark.parametrize('body', [b'zz\r\n', b'-1\r\n', b'0x4\r\nhalf\r\n0\r\n\r\n', b'+4\r\nhalf\r\n0\r\n\r\n', b'\r\n', b'', b'4\r\nhalfmore\r\n0\r\n\r\n', b'0\r\nX-Cut: 1'])
async def test_malformed_and_cut_bodies_never_count_as_whole(body: bytes) -> None:
    for read in (relay_chunked(source(body), Slow(), lambda _block: None), buffer_body(source(body), [], 'chunked', 1000)):
        with pytest.raises((ValueError, asyncio.IncompleteReadError)):
            await read
