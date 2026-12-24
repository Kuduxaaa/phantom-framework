"""
HAR round trip: flows recorded against a local test server are exported
and imported again, and come back with the same method,
URL, status, headers, bodies, sizes and times.
"""

import gzip
import json
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, List

import pytest

from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url
from tests.har_support import detail, exported, history, imported, set_export


PNG = b'\x89PNG\r\n\x1a\n' + bytes(range(256))

DOCUMENT = json.dumps({'user': 'alice', 'items': [1, 2, 3]}).encode()

ROUTES = {
    '/json':    (200, 'application/json', DOCUMENT, None),
    '/gzip':    (200, 'application/json', gzip.compress(DOCUMENT, mtime=0), 'gzip'),
    '/png':     (200, 'image/png', PNG, None),
    '/missing': (404, 'text/html', b'<h1>Not here</h1>', None),
}


@pytest.fixture
def lab() -> Iterator[str]:
    """
    Serve fixed documents on GET and echo request bodies on POST.

    Yields:
        Base URL of the server.
    """

    class Handler(BaseHTTPRequestHandler):
        """
        Serves the routes.
        """

        def reply(self, status: int, mime: str, body: bytes, coding: Any) -> None:
            """
            Send one response.
            """

            self.send_response(status)
            self.send_header('Content-Type', mime)
            self.send_header('Set-Cookie', 'sid=abc; Path=/; HttpOnly')

            if coding:
                self.send_header('Content-Encoding', coding)

            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            """
            Send the document of the path.
            """

            self.reply(*ROUTES[self.path.split('?')[0]])

        def do_POST(self) -> None:
            """
            Echo the request body.
            """

            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))

            self.reply(201, 'application/json', body, None)

        def log_message(self, *_args) -> None:
            """
            Keep test output quiet.
            """

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'

    finally:
        server.shutdown()
        server.server_close()


def record(client: TestClient, lab: str) -> None:
    """
    Replay one request per route, and a POST with a JSON body.
    """

    requests: List[Dict[str, Any]] = [
        {'method': 'GET', 'url': f'{lab}/json?q=1&q=2', 'headers': [['Accept', 'application/json'], ['X-Trace', 'a'], ['X-Trace', 'b']]},
        {'method': 'GET', 'url': f'{lab}/gzip', 'headers': [['Accept-Encoding', 'gzip']]},
        {'method': 'GET', 'url': f'{lab}/png'},
        {'method': 'GET', 'url': f'{lab}/missing'},
        {'method': 'POST', 'url': f'{lab}/echo', 'headers': [['Content-Type', 'application/json']], 'body': '{"name":"ünïcode"}'},
    ]

    for request in requests:
        response = client.post(f'{workspace_url()}/replay', json=request)

        assert response.status_code == 200, response.text


def comparable(flow: Dict[str, Any]) -> Dict[str, Any]:
    """
    The fields a round trip must keep.
    """

    def content(body: Any) -> Any:
        """
        Body content and its encoding, None without a body.
        """

        return body and (body['content'], body['encoding'], body['mime'])

    return {
        'method':           flow['method'],
        'url':              flow['url'],
        'status_code':      flow['status_code'],
        'http_version':     flow['http_version'],
        'request_headers':  flow['request_headers'],
        'response_headers': flow['response_headers'],
        'request_body':     content(flow['request_body']),
        'response_body':    content(flow['response_body']),
        'response_size':    flow['response_size'],
        'in_scope':         flow['in_scope'],
        'created_at':       flow['created_at'],
    }


@pytest.mark.parametrize('decoded', ['true', 'false'])
def test_round_trip_keeps_the_exchange(client: TestClient, workspace: dict, lab: str, decoded: str) -> None:
    """
    Export (revealed, decoded or raw) then import again
    gives back every flow with the same values, in the same order.
    """

    record(client, lab)
    set_export(client, 'reveal')

    _, document = exported(client, decoded=decoded)
    originals = history(client)
    result = imported(client, document)

    known = {flow['id'] for flow in originals}
    originals = [detail(client, flow['id']) for flow in reversed(originals)]
    copies = [detail(client, flow['id']) for flow in reversed(history(client)) if flow['id'] not in known]

    assert result['imported'] == 5 and result['skipped'] == 0
    assert [comparable(flow) for flow in copies] == [comparable(flow) for flow in originals]
    assert {flow['source'] for flow in copies} == {'import'}


def test_raw_export_keeps_coded_bytes(client: TestClient, workspace: dict, lab: str) -> None:
    """
    With `decoded=false` the stored gzip bytes travel unchanged, so the
    imported flow downloads the same raw body.
    """

    record(client, lab)
    set_export(client, 'reveal')

    _, document = exported(client, decoded='false')
    originals = history(client)

    imported(client, document)

    original = next(flow for flow in originals if flow['path'] == '/gzip')
    copy = next(flow for flow in history(client) if flow['path'] == '/gzip' and flow['id'] != original['id'])

    def raw(flow_id: int) -> bytes:
        """
        Stored response bytes.
        """

        return client.get(f'{workspace_url()}/flows/{flow_id}/body/response').content

    assert raw(copy['id']) == raw(original['id']) == gzip.compress(DOCUMENT, mtime=0)


def test_redacted_export_round_trips_with_placeholders(client: TestClient, workspace: dict, lab: str) -> None:
    """
    The default (redacted) export imports cleanly and is flagged as a
    redacted source; masked cookie values stay masked.
    """

    record(client, lab)

    _, document = exported(client)
    originals = history(client)
    result = imported(client, document)

    copy = detail(client, history(client)[0]['id'])

    assert copy['id'] not in {flow['id'] for flow in originals}

    assert result['redacted_source'] is True and result['imported'] == 5
    cookie = next(value for name, value in copy['response_headers'] if name.lower() == 'set-cookie')

    assert cookie.startswith('sid=') and 'abc' not in cookie
