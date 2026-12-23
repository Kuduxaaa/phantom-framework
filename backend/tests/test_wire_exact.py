"""
Requests leave exactly as written and proxied responses come back as the
site sent them: Repeater, Intruder, the scan client and the proxy, read
off the socket by a server that parses nothing.
"""

import asyncio
import socket
import threading

from contextlib import contextmanager
from typing import Iterator, List

import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.scanners.http_client import HTTPClient
from app.core.wire_url import split_target, wire_target
from tests.intruder_support import create as create_attack, finished, template, values
from tests.repeater_support import raw, target_tab, verb


ANSWER = b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Only: yes\r\nConnection: close\r\n\r\nhello'


class RawServer:
    """
    Keeps the request lines it reads.
    """

    def __init__(self, port: int):
        self.port = port
        self.lines: List[str] = []
        self.answers: List[bytes] = []

    def targets(self) -> List[str]:
        """
        The request target of every request.
        """

        return [line.split(' ')[1] for line in self.lines]


@contextmanager
def raw_server() -> Iterator[RawServer]:
    """
    Answer every connection with the next queued answer, or `ANSWER`.
    """

    listener = socket.create_server(('127.0.0.1', 0))
    server = RawServer(listener.getsockname()[1])

    def answer(connection: socket.socket) -> None:
        with connection:
            data = b''

            while b'\r\n\r\n' not in data:
                chunk = connection.recv(65536)

                if not chunk:
                    return

                data += chunk

            server.lines.append(data.split(b'\r\n', 1)[0].decode('latin-1'))
            connection.sendall(server.answers.pop(0) if server.answers else ANSWER)

    def run() -> None:
        while True:
            try:
                connection, _ = listener.accept()

            except OSError:
                return

            threading.Thread(target=answer, args=(connection,), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()

    try:
        yield server

    finally:
        listener.close()


@pytest.fixture
def server() -> Iterator[RawServer]:
    """
    A running raw server.
    """

    with raw_server() as running:
        yield running


def through_proxy(port: int, request: bytes) -> bytes:
    """
    Send bytes to the proxy and read until it closes.
    """

    with socket.create_connection(('127.0.0.1', port), timeout=10) as client:
        client.sendall(request)
        answer = b''

        while chunk := client.recv(65536):
            answer += chunk

    return answer


@pytest.mark.parametrize('url, target', [
    ('http://a.test', '/'),
    ('http://a.test?x=1', '/?x=1'),
    ('http://a.test/files/../../etc/passwd', '/files/../../etc/passwd'),
    ('http://a.test//x/./%2e%2e/%zz', '//x/./%2e%2e/%zz'),
    ('http://a.test/a b?q={"x"}|é#part', '/a%20b?q={"x"}|%C3%A9'),
])
def test_wire_target(url: str, target: str) -> None:
    """
    Only what a request line cannot carry is encoded.
    """

    assert wire_target(url) == target


def test_split_target() -> None:
    """
    Path and query as written.
    """

    assert split_target('http://a.test/x/../y?a=../b') == ('/x/../y', 'a=../b')


def test_repeater_sends_and_records_the_written_path(client: TestClient, vault: dict, server: RawServer) -> None:
    """
    Dot segments reach the target and the history.
    """

    tab = target_tab(client, vault['id'], server, raw=raw('/files/../../etc/passwd?f=../x{1}'))
    result = verb(client, vault['id'], tab['id'], 'send')

    assert server.targets() == ['/files/../../etc/passwd?f=../x{1}']
    assert result['flow']['path'] == '/files/../../etc/passwd' and result['flow']['query'] == 'f=../x{1}'


def test_intruder_payloads_are_not_normalised(client: TestClient, vault: dict, server: RawServer) -> None:
    """
    A traversal payload in the path arrives as a traversal.
    """

    attack = create_attack(client, vault['id'], server, template=template('/files/§x§'), payload_sets=[values('../../etc/passwd', '..%2f..%2fx')])

    client.post(f'/api/v1/vaults/{vault["id"]}/attacks/{attack["id"]}/start')
    finished(client, vault['id'], attack['id'])

    assert sorted(server.targets()) == ['/files/..%2f..%2fx', '/files/../../etc/passwd']


def test_scan_client_sends_as_written_and_follows_redirects(server: RawServer) -> None:
    """
    The written target applies to the first request only.
    """

    server.answers.append(b'HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')

    async def scan() -> dict:
        client = HTTPClient(follow_redirects=True)

        try:
            return await client.request('GET', f'http://127.0.0.1:{server.port}/a/../b')

        finally:
            await client.close()

    assert asyncio.run(scan())['status_code'] == 200
    assert server.targets() == ['/a/../b', '/next']


def test_proxy_changes_neither_request_nor_response(client: TestClient, vault: dict, settings: Settings, server: RawServer) -> None:
    """
    The target passes as written; the response keeps its length and gains
    no header.
    """

    started = client.post('/api/v1/proxy/start', json={'vault_id': vault['id']})

    assert started.status_code == 200, started.text

    line = f'GET http://127.0.0.1:{server.port}/x/../%2e%2e/y?q=%zz HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\nConnection: close\r\n\r\n'
    head, _, body = through_proxy(settings.PROXY_PORT, line.encode()).partition(b'\r\n\r\n')
    names = {part.split(b':', 1)[0].lower() for part in head.split(b'\r\n')[1:]}

    assert server.targets() == ['/x/../%2e%2e/y?q=%zz']
    assert body == b'hello' and names == {b'content-length', b'x-only', b'connection'}


def test_proxy_does_not_hide_a_response_cut_short(client: TestClient, vault: dict, settings: Settings, server: RawServer) -> None:
    """
    A body shorter than declared ends the client's connection.
    """

    server.answers.append(b'HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello')
    client.post('/api/v1/proxy/start', json={'vault_id': vault['id']})

    answer = through_proxy(settings.PROXY_PORT, f'GET http://127.0.0.1:{server.port}/ HTTP/1.1\r\nHost: x\r\n\r\n'.encode())

    assert b'Content-Length: 50' in answer
