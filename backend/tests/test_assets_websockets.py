"""
Find WebSockets: a path that answers the upgrade with 101 and the right
Sec-WebSocket-Accept becomes a WebSocket asset exposed by its host; a
101 with a wrong accept value, or any other status, is not one; no frame
is sent after the handshake; the emergency stop refuses the run.
"""

import socket
import threading

from typing import Dict, Iterator, List

import pytest

from fastapi.testclient import TestClient

from app.core.assets.websockets import accept_for, parse
from app.services.assets import websockets as service


class Server:
    """
    A tiny HTTP server: /ws upgrades properly, /hub answers 101 with a
    wrong accept value, everything else is 404. Records what each
    connection sent after its request head.
    """

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.extra: List[bytes] = []
        self.running = True

    def answer(self, head: str) -> bytes:
        path = head.split(' ', 2)[1]
        headers: Dict[str, str] = {}

        for line in head.split('\r\n')[1:]:
            name, _sep, value = line.partition(':')
            headers[name.strip().lower()] = value.strip()

        key = headers.get('sec-websocket-key', '')

        if path == '/ws':
            return f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_for(key)}\r\nSec-WebSocket-Protocol: graphql-ws\r\n\r\n'.encode()

        if path == '/hub':
            return b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n'

        return b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n'

    def serve(self) -> None:
        while self.running:
            try:
                connection, _address = self.sock.accept()

            except OSError:
                return

            try:
                connection.settimeout(2)
                data = b''

                while b'\r\n\r\n' not in data:
                    chunk = connection.recv(4096)

                    if not chunk:
                        break

                    data += chunk

                head, _sep, rest = data.partition(b'\r\n\r\n')
                connection.sendall(self.answer(head.decode('latin-1')))

                try:
                    rest += connection.recv(4096)

                except OSError:
                    pass

                self.extra.append(rest)

            finally:
                connection.close()


@pytest.fixture
def server() -> Iterator[Server]:
    running = Server()
    threading.Thread(target=running.serve, daemon=True).start()

    yield running

    running.running = False
    running.sock.close()


def test_accept_value_is_checked() -> None:
    key = 'dGhlIHNhbXBsZSBub25jZQ=='

    assert accept_for(key) == 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='

    good = parse(f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept_for(key)}\r\n\r\n'.encode(), key)
    wrong = parse(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: nope\r\n\r\n', key)
    other = parse(b'HTTP/1.1 200 OK\r\n\r\n', key)

    assert good.upgraded and good.status == 101
    assert not wrong.upgraded and wrong.status == 101
    assert not other.upgraded and other.status == 200


def test_paths_that_upgrade_become_assets(client: TestClient, workspace: dict, server: Server, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service, 'FALLBACK', [('http', server.port)])
    monkeypatch.setattr(service, 'PATHS', ('/', '/ws', '/hub'))
    client.post('/api/v1/assets/import', json={'format': 'csv', 'content': 'type,value\nip,127.0.0.1\n', 'dry_run': False})

    result = client.post('/api/v1/assets/websockets', json={})

    assert result.status_code == 200, result.text
    assert result.json()['tried'] == 3
    assert [item['url'] for item in result.json()['found']] == [f'ws://127.0.0.1:{server.port}/ws']
    assert result.json()['found'][0]['protocol'] == 'graphql-ws'
    assert result.json()['created'] >= 1

    sockets = client.get('/api/v1/assets', params={'type': 'websocket', 'limit': 50}).json()['items']

    assert any(item['value'].endswith(f':{server.port}/ws') for item in sockets)
    assert all(extra == b'' for extra in server.extra)


def test_no_service_is_reported(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    port = closed.getsockname()[1]
    closed.close()

    monkeypatch.setattr(service, 'FALLBACK', [('http', port)])
    client.post('/api/v1/assets/import', json={'format': 'csv', 'content': 'type,value\nip,127.0.0.1\n', 'dry_run': False})

    result = client.post('/api/v1/assets/websockets', json={}).json()

    assert result['found'] == []
    assert {'host': f'127.0.0.1:{port}', 'reason': 'no answer'} in result['skipped']


def test_emergency_stop_refuses(client: TestClient, workspace: dict) -> None:
    client.post('/api/v1/system/halt', json={'reason': 'test'})
    halted = client.post('/api/v1/assets/websockets', json={})
    client.post('/api/v1/system/resume')

    assert halted.status_code in (409, 423), halted.text


def test_agents_cannot_run_it(client: TestClient, workspace: dict) -> None:
    assert client.post('/api/v1/assets/websockets', json={}, headers={'Authorization': 'Bearer phm_pat_x'}).status_code == 403
