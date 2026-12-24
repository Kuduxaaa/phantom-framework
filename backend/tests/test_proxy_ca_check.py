"""
`https://phantom/` through the proxy: a client that trusts Phantom's CA
completes the handshake and reads `{"trusted": true}` from `/ca-check`,
one that does not fails the handshake, nothing is forwarded or
captured, and the page at `http://phantom/` carries the check.
"""

import ssl

import httpx
import pytest

from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import start_proxy, stored_flows


def browser(settings: Settings, verify) -> httpx.Client:
    return httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=15, trust_env=False, verify=verify)


def test_a_client_that_trusts_the_ca_reads_the_check(client: TestClient, workspace: dict, settings: Settings) -> None:
    start_proxy(client)
    ca = client.app.state.container.proxy.certs.ca_cert_path

    with browser(settings, ssl.create_default_context(cafile=str(ca))) as trusted:
        answer = trusted.get('https://phantom/ca-check')
        other = trusted.get('https://phantom/anything')

    assert answer.status_code == 200 and answer.json() == {'trusted': True}
    assert answer.headers['access-control-allow-origin'] == 'http://phantom' and answer.headers['cache-control'] == 'no-store'
    assert other.status_code == 404
    assert stored_flows(client) == []


def test_a_client_that_does_not_trust_the_ca_fails_the_handshake(client: TestClient, workspace: dict, settings: Settings) -> None:
    start_proxy(client)

    with browser(settings, ssl.create_default_context()) as untrusted:
        with pytest.raises(httpx.ConnectError):
            untrusted.get('https://phantom/ca-check')


def test_the_page_runs_the_check_only_when_opened_as_phantom(client: TestClient, workspace: dict, settings: Settings) -> None:
    start_proxy(client)

    with browser(settings, True) as plain:
        page = plain.get('http://phantom/').text

    assert "location.hostname === 'phantom'" in page and 'https://phantom/ca-check' in page
