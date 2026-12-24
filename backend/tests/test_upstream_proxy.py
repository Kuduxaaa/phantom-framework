"""
Upstream proxy: parsing and bypass rules, tunnels through HTTP and SOCKS5
proxies with credentials, the settings API (password kept encrypted and
never returned), and research traffic actually leaving through it.
"""

import asyncio
import json

from concurrent.futures import ThreadPoolExecutor
from typing import Iterator

import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.upstream_proxy import UpstreamProxy, UpstreamProxyError, open_tunnel
from tests.test_proxy_intercept import EchoServer, browse, echo, pool  # noqa: F401
from tests.upstream_support import SITE, FakeProxy


@pytest.fixture
def http_proxy() -> Iterator[FakeProxy]:
    proxy = FakeProxy('http').start()

    yield proxy

    proxy.stop()


@pytest.fixture
def socks_proxy() -> Iterator[FakeProxy]:
    proxy = FakeProxy('socks', credentials=('alice', 's3cret')).start()

    yield proxy

    proxy.stop()


def test_parse_and_bypass() -> None:
    """
    Addresses are read with defaults; loopback and bypass patterns go
    directly; bad addresses are refused.
    """

    proxy = UpstreamProxy.parse('socks5h://u:p%40ss@10.0.0.5', ('*.internal', '10.*'))

    assert (proxy.scheme, proxy.port, proxy.username, proxy.password) == ('socks5', 1080, 'u', 'p@ss')
    assert proxy.url(credentials=False) == 'socks5://10.0.0.5:1080'
    assert proxy.applies('example.com')
    assert not proxy.applies('db.internal')
    assert not proxy.applies('10.1.2.3')
    assert not proxy.applies('127.0.0.1')
    assert not proxy.applies('localhost')
    assert UpstreamProxy.parse('http://proxy:3128').port == 3128

    for bad in ('ftp://x:1', 'http://', 'http://x:1/path', 'http://x:99999'):
        with pytest.raises(ValueError):
            UpstreamProxy.parse(bad)


def raw_get(proxy: UpstreamProxy, port: int) -> bytes:
    async def run() -> bytes:
        reader, writer = await open_tunnel(proxy, SITE, port, 5)
        writer.write(f'GET /via HTTP/1.1\r\nHost: {SITE}\r\nConnection: close\r\n\r\n'.encode())
        await writer.drain()
        data = await reader.read()
        writer.close()

        return data

    return asyncio.run(run())


def test_tunnels_through_http_and_socks_with_credentials(echo: EchoServer, http_proxy: FakeProxy, socks_proxy: FakeProxy) -> None:
    """
    A tunnel opens through an HTTP proxy (CONNECT, Basic credentials) and
    a SOCKS5 proxy (the name resolved by the proxy, user and password);
    wrong SOCKS credentials are refused with a clear error.
    """

    port = int(echo.url.rsplit(':', 1)[1])

    via_http = UpstreamProxy.parse(f'http://bob:pw@127.0.0.1:{http_proxy.port}')

    assert b'"path": "/via"' in raw_get(via_http, port)
    assert http_proxy.requests == [f'CONNECT {SITE}:{port} HTTP/1.1']
    assert http_proxy.auth == ['bob:pw']

    via_socks = UpstreamProxy.parse(f'socks5://alice:s3cret@127.0.0.1:{socks_proxy.port}')

    assert b'"path": "/via"' in raw_get(via_socks, port)
    assert socks_proxy.requests == [f'SOCKS {SITE}:{port}']

    wrong = UpstreamProxy.parse(f'socks5://alice:nope@127.0.0.1:{socks_proxy.port}')

    with pytest.raises(UpstreamProxyError, match='user name or password'):
        raw_get(wrong, port)


def test_settings_hide_and_encrypt_the_password(client: TestClient, http_proxy: FakeProxy) -> None:
    """
    The password is stored encrypted and never returned; leaving it out
    keeps it, an empty one removes it; an unusable address is refused;
    the test opens a tunnel through the saved proxy.
    """

    url = f'http://127.0.0.1:{http_proxy.port}'
    saved = client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': url, 'username': 'bob', 'password': 'hunter2', 'bypass': ['*.Internal']})

    assert saved.status_code == 200, saved.text
    assert saved.json() == {'enabled': True, 'url': url, 'username': 'bob', 'has_password': True, 'bypass': ['*.internal'], 'socks': False}
    assert 'hunter2' not in json.dumps(client.get('/api/v1/settings').json())

    kept = client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': url, 'username': 'bob', 'bypass': []}).json()

    assert kept['has_password'] is True
    assert client.app.state.container.proxy.upstream.current.password == 'hunter2'

    cleared = client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': url, 'username': 'bob', 'password': '', 'bypass': []}).json()

    assert cleared['has_password'] is False

    refused = client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': 'gopher://x:1'})

    assert refused.status_code == 422

    tested = client.post('/api/v1/proxy/upstream/test').json()

    assert isinstance(tested['ok'], bool) and tested['message']
    assert http_proxy.requests == ['CONNECT example.com:443 HTTP/1.1']

    client.put('/api/v1/proxy/upstream', json={'enabled': False, 'url': url})

    assert client.app.state.container.proxy.upstream.current is None


def test_research_traffic_goes_through_the_upstream(
    client:      TestClient,
    echo:        EchoServer,
    settings:    Settings,
    pool:        ThreadPoolExecutor,
    http_proxy:  FakeProxy,
    socks_proxy: FakeProxy,
) -> None:
    """
    Browser traffic through the intercepting proxy uses an HTTP upstream;
    replay uses a SOCKS5 upstream; plain http:// through the proxy with a
    SOCKS upstream is refused with an explanation.
    """

    port = int(echo.url.rsplit(':', 1)[1])
    client.patch('/api/v1/workspace', json={'name': 'Upstream', 'target_domain': SITE})

    assert client.post('/api/v1/proxy/start', json={}).json()['running'] is True

    client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': f'http://127.0.0.1:{http_proxy.port}'})

    answer = browse(pool, settings, 'GET', f'http://{SITE}:{port}/browsed').result(timeout=15)

    assert answer.status_code == 200
    assert json.loads(answer.content)['path'] == '/browsed'
    assert http_proxy.requests == [f'GET http://{SITE}:{port}/browsed HTTP/1.1']

    client.put('/api/v1/proxy/upstream', json={'enabled': True, 'url': f'socks5://127.0.0.1:{socks_proxy.port}', 'username': 'alice', 'password': 's3cret'})

    replayed = client.post('/api/v1/replay', json={'method': 'GET', 'url': f'http://{SITE}:{port}/replayed'})

    assert replayed.status_code in (200, 201), replayed.text
    assert '/replayed' in replayed.json()['response_body']['content']
    assert socks_proxy.requests == [f'SOCKS {SITE}:{port}']

    refused = browse(pool, settings, 'GET', f'http://{SITE}:{port}/plain').result(timeout=15)

    assert refused.status_code == 502
    assert 'SOCKS' in refused.text

    client.put('/api/v1/proxy/upstream', json={'enabled': False, 'url': ''})
    client.post('/api/v1/proxy/stop')
