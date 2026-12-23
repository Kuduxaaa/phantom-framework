"""
Plain `http://` requests through the proxy leave as the client wrote
them: every repeated header, no header of the proxy's own, a lone `?`
and HTTP/1.0.
"""

import socket

from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import start_proxy, stored_flows
from tests.raw_server import raw_server
from tests.test_proxy_intercept import wait_until


def through(port: int, data: bytes) -> bytes:
    """
    Raw bytes to the proxy and its whole answer.
    """

    with socket.create_connection(('127.0.0.1', port), timeout=10) as connection:
        connection.sendall(data)
        answer = b''

        while b'ok' not in answer and (block := connection.recv(65536)):
            answer += block

    return answer


def test_plain_requests_are_relayed_as_written(client: TestClient, vault: dict, settings: Settings) -> None:
    """
    What the site receives is what history stores.
    """

    start_proxy(client, vault['id'])

    with raw_server() as server:
        origin = f'http://127.0.0.1:{server.port}'
        host = f'Host: 127.0.0.1:{server.port}\r\n'

        answer = through(settings.PROXY_PORT, f'GET {origin}/a? HTTP/1.1\r\n{host}X-A: 1\r\nx-a: 2\r\n\r\n'.encode())
        through(settings.PROXY_PORT, f'POST {origin}/b HTTP/1.0\r\n{host}Content-Length: 3\r\n\r\nabc'.encode())

        wait_until(lambda: len(stored_flows(client, vault['id'])) == 2)

    first, second = (data.decode() for data in server.received)
    names = [line.split(':', 1)[0].lower() for line in (first + second).split('\r\n') if ':' in line]

    assert b'X-MiXed: yes' in answer
    assert first.startswith('GET /a? HTTP/1.1\r\n') and 'X-A: 1\r\nX-A: 2\r\n' in first
    assert second.startswith('POST /b HTTP/1.0\r\n') and second.endswith('\r\n\r\nabc')
    assert not {'user-agent', 'accept', 'accept-encoding', 'content-type'} & set(names)
