"""
Requests sent byte for byte: a raw socket server keeps exactly what
arrived, for the Repeater and Intruder senders, and answers with header
names in its own spelling.
"""

import httpx
import pytest

from fastapi.testclient import TestClient

from app.core.intruder.request import Endpoint, build_request, parse_request
from app.core.network_errors import network_failure
from app.runtime.intruder.sender import needs_exact
from tests.raw_server import raw_server
from tests.repeater_support import API, create, verb


WRITTEN = [
    pytest.param('POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1\r\n\r\nabcdef', id='short length'),
    pytest.param('POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 6\r\nContent-Length: 0\r\n\r\nabcdef', id='two lengths'),
    pytest.param('POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nabcdef', id='no length'),
    pytest.param('POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /b HTTP/1.1\r\n\r\n', id='chunked with length'),
    pytest.param('gEt /a#frag HTTP/1.0\r\nX-A: 1\r\nx-a: 2\r\nHost: 127.0.0.1\r\n\r\n', id='method, version, order'),
    pytest.param('OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n', id='asterisk'),
]


@pytest.mark.parametrize('written', WRITTEN)
def test_repeater_sends_what_is_written(client: TestClient, vault: dict, written: str) -> None:
    """
    With Update Content-Length off nothing is corrected or added.
    """

    with raw_server() as server:
        tab = create(client, vault['id'], raw=written, scheme='http', host='127.0.0.1', port=server.port, settings={'update_content_length': False, 'timeout': 5})
        result = verb(client, vault['id'], tab['id'], 'send')

    assert server.received == [written.encode()]
    assert result['send']['status'] == 'completed' and result['flow']['response_headers'][0] == ['X-MiXed', 'yes']


def test_chunked_body_gets_no_length_of_its_own(client: TestClient, vault: dict) -> None:
    """
    With Update Content-Length on, a wrong length is corrected where it
    stands and a hand-written chunked body is left alone.
    """

    host = 'Host: 127.0.0.1\r\n'

    with raw_server() as server:
        for text in (f'POST / HTTP/1.1\r\nContent-Length: 99\r\n{host}\r\nabc', f'POST / HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n'):
            tab = create(client, vault['id'], raw=text, scheme='http', host='127.0.0.1', port=server.port)
            verb(client, vault['id'], tab['id'], 'send')

    assert server.received[0] == f'POST / HTTP/1.1\r\nContent-Length: 3\r\n{host}\r\nabc'.encode()
    assert server.received[1] == f'POST / HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n'.encode()


@pytest.mark.parametrize('answer, reason', [
    (b'', 'without an answer'),
    (b'SSH-2.0-x\r\n', 'did not answer with HTTP'),
    (b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc', 'after 3 of 9 body bytes'),
])
def test_broken_answers_say_why(client: TestClient, vault: dict, answer: bytes, reason: str) -> None:
    """
    A server that does not finish its answer is a failed send in words.
    """

    with raw_server(answer) as server:
        tab = create(client, vault['id'], raw='GET / HTTP/1.1\nHost: 127.0.0.1\n\n', scheme='http', host='127.0.0.1', port=server.port)
        send = verb(client, vault['id'], tab['id'], 'send')['send']

    assert send['status'] == 'failed' and reason in send['error']


@pytest.mark.parametrize('text', [
    'GET / HTTP/1.1\nHost: 127.0.0.1\nHost: evil.test\n\n',
    'GET / HTTP/1.1\nHost : evil.test\n\n',
    'CONNECT evil.test:443 HTTP/1.1\nHost: 127.0.0.1\n\n',
])
def test_every_named_host_must_be_in_scope(client: TestClient, vault: dict, text: str) -> None:
    """
    A second Host header or a CONNECT target does not get past the scope.
    """

    with raw_server() as server:
        tab = create(client, vault['id'], raw=text, scheme='http', host='127.0.0.1', port=server.port)
        verb(client, vault['id'], tab['id'], 'send', status=422)

    assert server.received == []


def test_replay_checks_the_host_header(client: TestClient, vault: dict) -> None:
    """
    `/replay` refuses an out-of-scope Host like the Repeater does.
    """

    with raw_server() as server:
        refused = client.post(f'{API}/vaults/{vault["id"]}/replay', json={'method': 'GET', 'url': f'http://127.0.0.1:{server.port}/', 'headers': [['Host', 'evil.test']]})
        flow = client.post(f'{API}/vaults/{vault["id"]}/replay', json={'method': 'GET', 'url': f'http://127.0.0.1:{server.port}/'}).json()

    assert refused.status_code == 422 and refused.json()['error']['code'] == 'out_of_scope'
    assert len(server.received) == 1 and flow['response_headers'][0] == ['X-MiXed', 'yes']


def test_only_unusual_attack_requests_leave_the_pool() -> None:
    """
    Intruder keeps its pooled connections for ordinary requests.
    """

    endpoint = Endpoint('http', '127.0.0.1', 80)

    def exact(data: bytes, update: bool = True) -> bool:
        return needs_exact(build_request(parse_request(data), endpoint, update))

    assert not exact(b'GET /a HTTP/1.1\r\nHost: a\r\n\r\n') and not exact(b'POST /a HTTP/1.1\r\nHost: a\r\n\r\nabc')
    assert exact(b'POST /a HTTP/1.1\r\nHost: a\r\n\r\nabc', update=False) and exact(b'get /a HTTP/1.1\r\n\r\n')
    assert exact(b'GET /a HTTP/1.0\r\n\r\n') and exact(b'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')


def test_a_failure_always_has_a_reason() -> None:
    """
    Errors httpx leaves empty get a text.
    """

    assert network_failure(httpx.ReadTimeout(''), 10) == 'ReadTimeout: no answer within 10 s'
    assert network_failure(httpx.ConnectError('')) == 'ConnectError: the connection failed'


def test_a_chunked_body_typed_in_an_editor_gets_crlf(client: TestClient, vault: dict) -> None:
    """
    The editor writes LF; the chunks still arrive well formed.
    """

    with raw_server() as server:
        tab = create(client, vault['id'], raw='POST / HTTP/1.1\nHost: 127.0.0.1\nTransfer-Encoding: chunked\n\n3\nabc\n0\n\n', scheme='http', host='127.0.0.1', port=server.port)
        verb(client, vault['id'], tab['id'], 'send')

    assert server.received[0].endswith(b'\r\n\r\n3\r\nabc\r\n0\r\n\r\n')
