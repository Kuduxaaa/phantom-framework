"""
HTTP/2 inside CONNECT tunnels: when the server chooses h2 the client is
offered h2 too, and every stream is captured as its own HTTP/2
exchange; requests carry their body, responses stream with their
trailers; intercept holds and edits HTTP/2 requests and responses; a
client that keeps to HTTP/1.1 still works with an HTTP/2 server; with
HTTP/2 off, tunnels stay HTTP/1.1. A stream that is given up does not
starve the others.
"""

import asyncio

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator

import httpx
import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.proxy.certs import CertManager
from app.core.proxy.h2.endpoint import H2Endpoint
from app.runtime.intercept import InterceptRuntime
from tests.capture_support import start_proxy, stored_flows
from tests.h2_support import H2Server, h2_server
from tests.test_proxy_intercept import held, start, wait_until


@pytest.fixture
def server(tmp_path: Path) -> Iterator[H2Server]:
    with h2_server(str(tmp_path / 'h2-ca')) as running:
        yield running


@pytest.fixture
def pool() -> Iterator[ThreadPoolExecutor]:
    executor = ThreadPoolExecutor(max_workers=4)

    try:
        yield executor

    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def trust(client: TestClient, server: H2Server) -> None:
    assert client.put('/api/v1/proxy/tls', json={'ca_bundle': server.ca_file}).status_code == 200


def browser(settings: Settings, http2: bool = True) -> httpx.Client:
    return httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=False, timeout=30, trust_env=False, http2=http2, http1=True)


def test_mitm_context_offers_h2_only_when_asked() -> None:
    certs = CertManager()

    assert certs.get_context('a.example.test').get_ciphers()
    assert certs.get_context('a.example.test') is not certs.get_context('a.example.test', http2=True)


def test_streams_are_captured_as_http2(client: TestClient, workspace: dict, settings: Settings, server: H2Server) -> None:
    trust(client, server)
    start_proxy(client)

    with browser(settings) as tab:
        got = tab.get(f'{server.url}/items?page=2', headers={'x-test': 'one'})
        posted = tab.post(f'{server.url}/items', content=b'{"name": "x"}', headers={'content-type': 'application/json'})
        streamed = tab.get(f'{server.url}/stream')

    assert got.http_version == 'HTTP/2'
    assert got.json()['path'] == '/items?page=2'
    assert got.json()['headers']['x-test'] == 'one'
    assert got.headers['x-server'] == 'h2-test'
    assert posted.json()['body'] == '{"name": "x"}'
    assert streamed.content == b'first second third'
    assert server.connections == 1

    flows = wait_until(lambda: (lambda rows: rows if len(rows) >= 3 else None)(stored_flows(client)))
    by_path = {(flow.method, flow.path): flow for flow in flows}

    get = by_path[('GET', '/items')]

    assert get.http_version == 'HTTP/2'
    assert get.query == 'page=2'
    assert get.status_code == 200
    assert by_path[('POST', '/items')].request_body == b'{"name": "x"}'
    assert by_path[('GET', '/stream')].response_body == b'first second third'


def test_intercept_edits_http2_request_and_response(client: TestClient, workspace: dict, settings: Settings, server: H2Server, pool: ThreadPoolExecutor) -> None:
    trust(client, server)
    start(client, workspace, responses=True)

    def send() -> httpx.Response:
        with browser(settings) as tab:
            return tab.post(f'{server.url}/edit', content=b'original')

    pending = pool.submit(send)
    request = held(client)[0]

    assert request['direction'] == 'request'

    client.post(f'/api/v1/proxy/intercept/items/{request["id"]}/forward', json={'body': 'edited body'})

    response = held(client)[0]

    assert response['direction'] == 'response'

    client.post(f'/api/v1/proxy/intercept/items/{response["id"]}/forward', json={'body': '{"patched": true}'})

    answer = pending.result(timeout=15)

    assert answer.http_version == 'HTTP/2'
    assert answer.json() == {'patched': True}
    assert server.received[-1]['body'] == b'edited body'
    assert server.received[-1]['headers']['content-length'] == str(len(b'edited body'))


def test_http1_client_still_reaches_an_http2_server(client: TestClient, workspace: dict, settings: Settings, server: H2Server) -> None:
    trust(client, server)
    start_proxy(client)

    with browser(settings, http2=False) as tab:
        answer = tab.get(f'{server.url}/old')

    assert answer.http_version == 'HTTP/1.1'
    assert answer.json()['path'] == '/old'


def test_http2_can_be_turned_off(client: TestClient, workspace: dict, settings: Settings, server: H2Server) -> None:
    assert client.get('/api/v1/proxy/protocols').json() == {'http2': True}
    assert client.put('/api/v1/proxy/protocols', json={'http2': False}).json() == {'http2': False}

    trust(client, server)
    start_proxy(client)

    try:
        with browser(settings) as tab:
            answer = tab.get(f'{server.url}/off')

        assert answer.http_version == 'HTTP/1.1'
        assert answer.json()['path'] == '/off'

    finally:
        client.put('/api/v1/proxy/protocols', json={'http2': True})


def test_agents_cannot_change_protocols(client: TestClient) -> None:
    assert client.put('/api/v1/proxy/protocols', json={'http2': False}, headers={'Authorization': 'Bearer phm_pat_x'}).status_code == 403


def test_refused_uploads_do_not_starve_the_connection(client: TestClient, workspace: dict, settings: Settings, server: H2Server, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    An upload strict scope refuses is not read; what arrived of it is
    returned to the window all streams of the connection share.
    """

    async def refuses(_self, _host, _port, url=None) -> bool:
        return '/out' in (url or '')

    monkeypatch.setattr(InterceptRuntime, 'refuses', refuses)
    trust(client, server)
    start_proxy(client)

    with browser(settings) as tab:
        refused = [tab.post(f'{server.url}/out', content=b'r' * 12_000, timeout=5).status_code for _ in range(8)]
        accepted = tab.post(f'{server.url}/in', content=b'a' * 50_000, timeout=5)

    assert refused == [403] * 8 and accepted.status_code == 200


async def test_an_http2_stream_given_up_leaves_the_others_their_window() -> None:
    """
    What a stream had received but nobody read counts against the whole
    connection until it is returned.
    """

    accepted: asyncio.Queue = asyncio.Queue()
    listener = await asyncio.start_server(lambda reader, writer: accepted.put_nowait((reader, writer)), '127.0.0.1', 0)
    near = H2Endpoint(*await asyncio.open_connection('127.0.0.1', listener.sockets[0].getsockname()[1]), client_side=True)
    far = H2Endpoint(*await accepted.get(), client_side=False)

    await asyncio.gather(near.start(), far.start())

    async def answer() -> None:
        while True:
            stream = await far.incoming.get()

            if stream is None:
                return

            await far.send_headers(stream.id, [(b':status', b'200')])

            try:
                await far.send_data(stream.id, b'd' * 60_000, end=True)

            except ConnectionError:
                pass

    serving = asyncio.ensure_future(answer())
    head = [(b':method', b'GET'), (b':scheme', b'https'), (b':authority', b'a.test'), (b':path', b'/')]

    try:
        for _ in range(4):
            given_up = await near.open_request(head, end=True)

            while given_up.held < 60_000:
                await asyncio.wait_for(given_up.events.get(), 5)

            await near.reset(given_up)

    finally:
        serving.cancel()
        await near.close()
        await far.close()
        listener.close()
