"""
Multipart bodies through the proxy: a form upload with text fields, a
binary file part holding every byte value, CRLFs and boundary-like text,
and a multipart response, are relayed and stored byte for byte with
their content types; a large upload is relayed whole and stored as a
clean, flagged prefix under the body limit.
"""

import threading

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import httpx

from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import payload, start_proxy, stored_flows
from tests.test_proxy_intercept import wait_until


BOUNDARY = 'phantom-7d1f'

FILE = bytes(range(256)) + b'\r\n--phantom-7d1 not the boundary\r\n' + bytes(range(255, -1, -1))


def form(file: bytes) -> bytes:
    return b''.join([
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="title"\r\n\r\nquarterly report\r\n'.encode(),
        f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="file"; filename="blob.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(),
        file,
        f'\r\n--{BOUNDARY}--\r\n'.encode(),
    ])


class EchoHandler(BaseHTTPRequestHandler):
    """
    Answers a POST with its own body as multipart/mixed (same boundary),
    and the received byte count in a header.
    """

    protocol_version = 'HTTP/1.1'

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers['Content-Length']))

        self.send_response(200)
        self.send_header('Content-Type', f'multipart/mixed; boundary={BOUNDARY}')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Received', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        """
        Keep test output quiet.
        """


@contextmanager
def echo_server() -> Iterator[str]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), EchoHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'

    finally:
        server.shutdown()
        server.server_close()


def post(settings: Settings, url: str, body: bytes) -> httpx.Response:
    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=30, trust_env=False) as browser:
        return browser.post(url, content=body, headers={'Content-Type': f'multipart/form-data; boundary={BOUNDARY}'})


def header(headers: list, name: str) -> str:
    return next(value for key, value in headers if key.lower() == name.lower())


def test_multipart_upload_and_response_are_stored_byte_for_byte(client: TestClient, workspace: dict, settings: Settings) -> None:
    body = form(FILE)

    with echo_server() as base:
        start_proxy(client)
        answer = post(settings, f'{base}/upload', body)

    assert answer.status_code == 200 and answer.content == body

    flow = wait_until(lambda: (stored_flows(client) or [None])[0])

    assert flow.request_body == body and flow.request_size == len(body) and not flow.request_truncated
    assert flow.response_body == body and not flow.response_truncated
    assert header(flow.request_headers, 'Content-Type') == f'multipart/form-data; boundary={BOUNDARY}'
    assert header(flow.response_headers, 'Content-Type') == f'multipart/mixed; boundary={BOUNDARY}'


def test_large_multipart_upload_is_relayed_whole_and_stored_as_a_flagged_prefix(client: TestClient, workspace: dict, settings: Settings) -> None:
    body = form(payload(3 * 1024 * 1024))

    with echo_server() as base:
        start_proxy(client)
        answer = post(settings, f'{base}/upload', body)

    assert answer.status_code == 200 and answer.headers['X-Received'] == str(len(body)) and answer.content == body

    flow = wait_until(lambda: (stored_flows(client) or [None])[0])

    assert flow.request_size == len(body) and flow.request_truncated
    assert len(flow.request_body) == settings.PROXY_BODY_LIMIT and body.startswith(flow.request_body)
