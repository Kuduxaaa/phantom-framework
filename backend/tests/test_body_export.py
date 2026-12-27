"""
Body downloads under the export redaction policy, and replay of
non-ASCII header values.
"""

import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, List

import pytest
from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows


SECRET = 'hunter2-very-secret'
DOCUMENT = json.dumps({'user': 'alice', 'password': SECRET}).encode()


class Lab:
    """
    A running test server.

    Attributes:
        url: Base URL.
        raw_headers: Raw bytes of the X-Name header of each request.
    """

    def __init__(self, url: str, raw_headers: List[bytes]):
        self.url = url
        self.raw_headers = raw_headers


@pytest.fixture
def lab() -> Iterator[Lab]:
    """
    Serve `/plain` (JSON with a password) and `/gzip` (the same, gzip
    coded), and record the raw X-Name header bytes.
    """

    raw_headers: List[bytes] = []

    class Handler(BaseHTTPRequestHandler):
        """
        Serves the test documents.
        """

        def do_GET(self) -> None:
            """
            Send the document for the path.
            """

            raw_headers.append((self.headers.get('X-Name') or '').encode('latin-1'))

            body = gzip.compress(DOCUMENT) if self.path == '/gzip' else DOCUMENT

            self.send_response(200)
            self.send_header('Content-Type', 'application/json')

            if self.path == '/gzip':
                self.send_header('Content-Encoding', 'gzip')

            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args) -> None:
            """
            Keep test output quiet.
            """

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield Lab(f'http://127.0.0.1:{server.server_address[1]}', raw_headers)

    finally:
        server.shutdown()
        server.server_close()


def replay(client: TestClient, workspace: dict, url: str, headers: list | None = None) -> dict:
    """
    Replay a GET and return the recorded flow.
    """

    response = client.post('/api/v1/replay', json={'method': 'GET', 'url': url, 'headers': headers or []})

    assert response.status_code == 200, response.text

    return response.json()


def download(client: TestClient, workspace: dict, flow: dict, **params):
    """
    Download the response body of a flow.
    """

    return client.get(f'/api/v1/flows/{flow["id"]}/body/response', params=params)


def set_export(client: TestClient, mode: str) -> None:
    """
    Set the export redaction policy as the user.
    """

    assert client.put('/api/v1/settings/redaction', json={'export': {'mode': mode}}).status_code == 200


def test_download_is_redacted_by_default(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    The default export policy masks credentials in downloads and says so.
    """

    flow = replay(client, workspace, f'{lab.url}/plain')
    response = download(client, workspace, flow)

    assert response.status_code == 200
    assert response.headers['x-phantom-redacted'] == 'true'
    assert SECRET.encode() not in response.content
    assert b'alice' in response.content
    assert download(client, workspace, flow, reveal='true').status_code == 403


def test_coded_body_is_served_decoded_when_redacted(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    Raw gzip bytes cannot be masked in place, so a redacted download of
    a coded body is decoded first.
    """

    flow = replay(client, workspace, f'{lab.url}/gzip')
    response = download(client, workspace, flow)

    assert response.headers['x-phantom-redacted'] == 'true'
    assert response.headers['content-type'].startswith('application/json')
    assert b'alice' in response.content
    assert SECRET.encode() not in response.content


def test_reveal_policy_serves_stored_bytes(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    With exports set to reveal, downloads are the stored bytes, and a
    single download can still ask for redaction.
    """

    set_export(client, 'reveal')

    flow = replay(client, workspace, f'{lab.url}/gzip')
    raw = download(client, workspace, flow)

    assert raw.headers['x-phantom-redacted'] == 'false'
    assert gzip.decompress(raw.content) == DOCUMENT
    assert SECRET.encode() not in download(client, workspace, flow, reveal='false').content


def test_ask_policy_needs_a_choice(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    With exports set to ask, a download without a choice is refused with
    a conflict; either explicit choice is served.
    """

    set_export(client, 'ask')

    flow = replay(client, workspace, f'{lab.url}/plain')
    refused = download(client, workspace, flow)

    assert refused.status_code == 409
    assert refused.json()['error']['code'] == 'conflict'
    assert SECRET.encode() in download(client, workspace, flow, reveal='true').content
    assert SECRET.encode() not in download(client, workspace, flow, reveal='false').content


def test_replay_sends_non_ascii_header_values_as_utf8(client: TestClient, workspace: dict, lab: Lab) -> None:
    """
    A non-ASCII header value is sent as UTF-8 bytes instead of failing,
    and a non-ASCII header name is refused as an invalid value.
    """

    flow = replay(client, workspace, f'{lab.url}/plain', headers=[['X-Name', 'José ✓']])

    assert flow['error'] is None
    assert flow['status_code'] == 200
    assert lab.raw_headers[-1] == 'José ✓'.encode('utf-8')

    refused = client.post(
        '/api/v1/replay',
        json={'method': 'GET', 'url': f'{lab.url}/plain', 'headers': [['X-Naïve', 'a']]},
    )

    assert refused.status_code == 422
    assert refused.json()['error']['code'] == 'invalid_value'


@pytest.mark.parametrize('decoded', [True, False])
def test_download_with_an_unreadable_content_coding(client: TestClient, workspace: dict, decoded: bool) -> None:
    flow_id = seed_flows(client, [{
        'response_headers': [['Content-Encoding', 'gzip']],
        'response_body': b'unreadable stored bytes',
        'response_size': len(b'unreadable stored bytes'),
    }])[0]

    set_export(client, 'ask')
    url = f'/api/v1/flows/{flow_id}/body/response'
    assert client.get(url, params={'decoded': decoded}).status_code == 409
    masked = client.get(url, params={'decoded': decoded, 'reveal': False})
    assert masked.status_code == 422, masked.text
    assert masked.json()['error']['details']['reason'] == 'undecodable_body'
    assert b'unreadable stored bytes' not in masked.content

    revealed = client.get(url, params={'decoded': decoded, 'reveal': True})
    assert revealed.status_code == 200
    assert revealed.headers['x-phantom-redacted'] == 'false'
    assert revealed.content == b'unreadable stored bytes'
