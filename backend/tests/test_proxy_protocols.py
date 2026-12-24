"""
HTTP versions through the proxy: TLS interception negotiates HTTP/1.1
with a client that offers HTTP/2 first, and upstream contexts offer
HTTP/1.1 only; a client keeps one keep-alive connection to the proxy
for several requests; a chunked response that arrives slowly is relayed
whole and stored as sent.
"""

import ssl
import threading
import time

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import httpx

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.certs import CertManager
from app.core.tls.policy import insecure_context, verified_context
from tests.capture_support import start_proxy, stored_flows
from tests.test_proxy_intercept import wait_until


CHUNKS = [b'first part\n', b'second part\n', b'third part\n']


def handshake(client: ssl.SSLContext, server: ssl.SSLContext, hostname: str) -> str:
    """
    A TLS handshake in memory; the protocol both sides chose by ALPN.
    """

    client_in, client_out, server_in, server_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    left = client.wrap_bio(client_in, client_out, server_hostname=hostname)
    right = server.wrap_bio(server_in, server_out, server_side=True)

    for _ in range(10):
        for side in (left, right):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass

        server_in.write(client_out.read())
        client_in.write(server_out.read())

    return left.selected_alpn_protocol()


def test_interception_negotiates_http11_with_http2_clients() -> None:
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    client.set_alpn_protocols(['h2', 'http/1.1'])

    assert handshake(client, CertManager().get_context('shop.example.test'), 'shop.example.test') == 'http/1.1'


def test_upstream_contexts_offer_http11_only() -> None:
    server = CertManager().get_context('api.example.test')
    server.set_alpn_protocols(['h2', 'http/1.1'])

    assert handshake(insecure_context(), server, 'api.example.test') == 'http/1.1'

    offered = verified_context(None)

    assert offered.check_hostname is True


class StreamHandler(BaseHTTPRequestHandler):
    """
    `/stream` answers in slow chunks; anything else answers small.
    """

    protocol_version = 'HTTP/1.1'

    def do_GET(self) -> None:
        if self.path == '/stream':
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()

            for chunk in CHUNKS:
                self.wfile.write(f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n')
                self.wfile.flush()
                time.sleep(0.15)

            self.wfile.write(b'0\r\n\r\n')
            return

        body = b'ok'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        """
        Keep test output quiet.
        """


@contextmanager
def stream_server() -> Iterator[str]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), StreamHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'
    finally:
        server.shutdown()
        server.server_close()


def test_keep_alive_and_streaming_through_the_proxy(client: TestClient, workspace: dict, settings: Settings) -> None:
    with stream_server() as base:
        start_proxy(client)

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=30, trust_env=False) as browser:
            answers = [browser.get(f'{base}/page/{index}') for index in range(3)]
            streamed = browser.get(f'{base}/stream')
            pooled = len(browser._transport_for_url(httpx.URL(base))._pool.connections)

        assert [answer.status_code for answer in answers] == [200, 200, 200]
        assert pooled == 1
        assert streamed.status_code == 200 and streamed.content == b''.join(CHUNKS)

        flow = wait_until(lambda: next((row for row in stored_flows(client) if row.path == '/stream' and row.response_body), None))

        assert bytes(flow.response_body) == b''.join(CHUNKS)
