"""
Requests written with `HTTP/2` as their version, sent by the Repeater and
Intruder to a local HTTP/2 server.
"""

import json
import tempfile

import pytest

from fastapi.testclient import TestClient

from app.core.exact_h2 import request_headers
from app.services.intruder.flow_template import template_version
from tests.h2_support import H2Server, h2_server
from tests.raw_server import raw_server
from tests.repeater_support import create, verb


def send(client: TestClient, server: H2Server, text: str, **settings) -> dict:
    """
    Send a raw request to the server from a new tab.
    """

    client.put('/api/v1/proxy/tls', json={'ca_bundle': server.ca_file})

    tab = create(client, raw=text, scheme='https', host='127.0.0.1', port=int(server.url.rsplit(':', 1)[1]), settings={'timeout': 5, **settings})

    return verb(client, tab['id'], 'send')


def test_request_travels_over_http2_as_written(client: TestClient, workspace: dict) -> None:
    """
    The Host becomes the authority, names go out in lower case and a body
    larger than the flow-control window arrives whole.
    """

    body = 'x' * 300_000

    with tempfile.TemporaryDirectory() as folder, h2_server(folder) as server:
        result = send(client, server, f'POST /a/../b?x=1 HTTP/2\nHost: 127.0.0.1\nX-One: 1\nTE: trailers\n\n{body}')
        received = server.received[0]

    answer = json.loads(result['flow']['response_body']['content'])

    assert server.connections == 1
    assert (received['method'], received['path'], received['body'].decode()) == ('POST', '/a/../b?x=1', body)
    assert received['headers'] == {'x-one': '1', 'te': 'trailers', 'content-length': '300000'}
    assert result['send']['status'] == 'completed' and result['flow']['http_version'] == 'HTTP/2'
    assert answer['path'] == '/a/../b?x=1' and ['x-server', 'h2-test'] in result['flow']['response_headers']


def test_same_server_answers_http1(client: TestClient, workspace: dict) -> None:
    """
    The version written decides, not what the server prefers.
    """

    with tempfile.TemporaryDirectory() as folder, h2_server(folder) as server:
        result = send(client, server, 'GET /a HTTP/1.1\nHost: 127.0.0.1\n\n')

    assert server.connections == 0 and result['flow']['http_version'] == 'HTTP/1.1' and result['send']['status_code'] == 200


def test_slow_answer_keeps_its_trailers(client: TestClient, workspace: dict) -> None:
    """
    Every frame of the body is read and trailers follow the headers.
    """

    with tempfile.TemporaryDirectory() as folder, h2_server(folder) as server:
        flow = send(client, server, 'GET /stream HTTP/2\n\n')['flow']

    assert flow['response_body']['size'] == len('first second third')
    assert flow['response_headers'] == [['content-type', 'application/grpc'], ['grpc-status', '0']]


def test_redirect_is_followed_over_http2(client: TestClient, workspace: dict) -> None:
    """
    A followed redirect keeps the version.
    """

    with tempfile.TemporaryDirectory() as folder, h2_server(folder) as server:
        result = send(client, server, 'GET /moved HTTP/2\nHost: 127.0.0.1\n\n', follow_redirects=True)

    assert [item['path'] for item in server.received] == ['/moved', '/landed'] and server.connections == 2
    assert result['send']['status_code'] == 200


def test_reset_stream_says_why(client: TestClient, workspace: dict) -> None:
    """
    A stream the server resets is a failed send with its error code.
    """

    with tempfile.TemporaryDirectory() as folder, h2_server(folder) as server:
        result = send(client, server, 'GET /reset HTTP/2\nHost: 127.0.0.1\n\n')['send']

    assert result['status'] == 'failed' and 'REFUSED_STREAM' in result['error']


def test_server_without_http2_is_a_clear_failure(client: TestClient, workspace: dict) -> None:
    """
    A server that answers with HTTP/1.1 is not taken for an empty answer.
    """

    with raw_server() as server:
        tab = create(client, raw='GET / HTTP/2\nHost: 127.0.0.1\n\n', scheme='http', host='127.0.0.1', port=server.port, settings={'timeout': 5})
        result = verb(client, tab['id'], 'send')['send']

    assert result['status'] == 'failed' and 'HTTP/2' in result['error']


def test_first_host_names_the_authority() -> None:
    """
    Other headers keep their order and repeats.
    """

    sent = request_headers('get', 'https', 'fallback.test', '/x', [(b'X-A', b'1'), (b'Host', b'a.test'), (b'x-a', b'2'), (b'HOST', b'b.test')])

    assert sent == [
        (b':method', b'get'), (b':scheme', b'https'), (b':authority', b'a.test'), (b':path', b'/x'),
        (b'x-a', b'1'), (b'x-a', b'2'), (b'host', b'b.test'),
    ]


@pytest.mark.parametrize('template, version', [
    ('GET /§1§ HTTP/2\r\nHost: a\r\n\r\n', 'HTTP/2'),
    ('GET /§1§ HTTP/1.1\r\nHost: HTTP/2\r\n\r\n', 'HTTP/1.1'),
    ('GET /HTTP/2', 'HTTP/1.1'),
])
def test_template_version(template: str, version: str) -> None:
    """
    An attack's results are saved with the version of its request line.
    """

    assert template_version(template) == version
