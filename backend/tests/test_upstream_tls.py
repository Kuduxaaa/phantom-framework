"""
Upstream TLS verification through the proxy (CONNECT and plain path),
replay and the `/proxy/tls` settings API, against local HTTPS servers.
"""

import socket

from pathlib import Path

import httpx

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.tls import TLS_FAILURE_PREFIX
from tests.test_proxy_intercept import latest_flow
from tests.test_proxy_settings import build_client
from tests.tls_server import BODY, tls_server


def start_proxy(client: TestClient, workspace: dict) -> None:
    """
    Start capturing into a workspace.

    Args:
        client: API client.
        workspace: Workspace fixture.
    """

    assert client.post('/api/v1/proxy/start', json={}).status_code == 200


def through_proxy(settings: Settings, url: str) -> httpx.Response:
    """
    GET a URL through the proxy (CONNECT for https), trusting Phantom's CA.

    Args:
        settings: Settings with the proxy port.
        url: Target URL.

    Returns:
        Response seen by the client.
    """

    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', verify=False, timeout=30, trust_env=False) as browser:
        return browser.get(url)


def test_defaults_and_validation(client: TestClient, tmp_path: Path) -> None:
    """
    Verification is on by default; invalid patterns and unusable CA bundles
    are rejected with 422.
    """

    assert client.get('/api/v1/proxy/tls').json() == {
        'allow_insecure': False,
        'insecure_hosts': [],
        'ca_bundle':      None,
        'verify_default': True,
    }

    for bad in (['*'], ['*example.com'], ['https://x.test'], ['x.test:443']):
        assert client.put('/api/v1/proxy/tls', json={'insecure_hosts': bad}).status_code == 422

    missing = client.put('/api/v1/proxy/tls', json={'ca_bundle': str(tmp_path / 'missing.pem')})

    assert missing.status_code == 422
    assert 'not a file' in missing.json()['error']['message']
    assert client.put('/api/v1/proxy/tls', json={'unknown': 1}).status_code == 422


def test_settings_are_canonical_and_persist(settings: Settings) -> None:
    """
    Saved settings are canonical, survive a restart, and a PUT replaces
    them as a whole.
    """

    with build_client(settings) as client:
        saved = client.put('/api/v1/proxy/tls', json={'insecure_hosts': ['LAB.local', '*.Lab.local', 'lab.local']})

        assert saved.json()['insecure_hosts'] == ['lab.local', '*.lab.local']

    with build_client(settings, create_schema=False) as client:
        assert client.get('/api/v1/proxy/tls').json()['insecure_hosts'] == ['lab.local', '*.lab.local']

        replaced = client.put('/api/v1/proxy/tls', json={'allow_insecure': True}).json()

        assert replaced == {'allow_insecure': True, 'insecure_hosts': [], 'ca_bundle': None, 'verify_default': False}


def test_tunnel_refuses_unverified_upstream_and_records_it(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    CONNECT to a self-signed server: the client gets a readable 502, the
    request never reaches the server, and the flow carries the failure.
    """

    start_proxy(client, workspace)

    with tls_server() as server:
        response = through_proxy(settings, f'{server.url}/secret?x=1')

        assert response.status_code == 502
        assert response.text.startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.')
        assert '"127.0.0.1"' in response.text
        assert server.received == []

    flow = latest_flow(client)

    assert flow['path'] == '/secret'
    assert flow['scheme'] == 'https'
    assert flow['status_code'] is None
    assert flow['error'].startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.')


def test_tunnel_passes_with_host_exception(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    A host listed in `insecure_hosts` is relayed without verification; the
    change applies to the running proxy.
    """

    start_proxy(client, workspace)

    with tls_server() as server:
        assert through_proxy(settings, server.url).status_code == 502

        client.put('/api/v1/proxy/tls', json={'insecure_hosts': ['127.0.0.1']})
        response = through_proxy(settings, f'{server.url}/allowed')

        assert response.status_code == 200
        assert response.content == BODY
        assert server.received == ['/allowed']


def test_tunnel_passes_with_ca_bundle(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    Trusting the issuing CA through `ca_bundle` keeps verification on and
    lets the request through; another host stays verified.
    """

    start_proxy(client, workspace)

    with tls_server(issued_by_ca=True) as server:
        assert through_proxy(settings, server.url).text.startswith(f'{TLS_FAILURE_PREFIX}: unable to get local issuer certificate')

        assert client.put('/api/v1/proxy/tls', json={'ca_bundle': server.ca_file}).status_code == 200
        assert through_proxy(settings, f'{server.url}/trusted').status_code == 200

    with tls_server() as other:
        assert through_proxy(settings, other.url).status_code == 502


def absolute_get(settings: Settings, url: str, port: int) -> bytes:
    """
    Send an absolute-form GET on the plain proxy path.

    Args:
        settings: Settings with the proxy port.
        url: Absolute target URL.
        port: Target port, for the Host header.

    Returns:
        Raw response bytes.
    """

    request = (
        f'GET {url} HTTP/1.1\r\n'
        f'Host: 127.0.0.1:{port}\r\n'
        f'Connection: close\r\n\r\n'
    ).encode()

    raw = b''

    with socket.create_connection(('127.0.0.1', settings.PROXY_PORT), timeout=30) as sock:
        sock.sendall(request)

        while chunk := sock.recv(65536):
            raw += chunk

    return raw


def test_plain_path_https_url_is_verified(client: TestClient, workspace: dict, settings: Settings) -> None:
    """
    An absolute-form `GET https://...` on the plain path is sent over TLS
    (not downgraded to http) and verified too.
    """

    start_proxy(client, workspace)

    with tls_server() as server:
        raw = absolute_get(settings, f'{server.url}/plain', server.port)

        assert raw.startswith(b'HTTP/1.1 502')
        assert f'{TLS_FAILURE_PREFIX}: self-signed certificate.'.encode() in raw
        assert server.received == []

        flow = latest_flow(client)

        assert flow['path'] == '/plain'
        assert flow['error'].startswith(TLS_FAILURE_PREFIX)

        client.put('/api/v1/proxy/tls', json={'insecure_hosts': ['127.0.0.1']})
        raw = absolute_get(settings, f'{server.url}/plain-ok', server.port)

        assert raw.startswith(b'HTTP/1.1 200')
        assert BODY in raw
        assert server.received == ['/plain-ok']


def test_replay_is_verified(client: TestClient, workspace: dict) -> None:
    """
    Replay records a verification failure with the shared message and
    succeeds once the host has an exception.
    """

    with tls_server() as server:
        failed = client.post('/api/v1/replay', json={'method': 'GET', 'url': f'{server.url}/r'})

        assert failed.status_code == 200
        assert failed.json()['error'].startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.')
        assert server.received == []

        client.put('/api/v1/proxy/tls', json={'insecure_hosts': ['127.0.0.1']})
        passed = client.post('/api/v1/replay', json={'method': 'GET', 'url': f'{server.url}/r'})

        assert passed.json()['status_code'] == 200
        assert passed.json()['error'] is None
        assert server.received == ['/r']
