"""
Upstream TLS verification in the scan HTTP client and the scan runner.
"""

import time

from fastapi.testclient import TestClient

from app.core.scanners.http_client import HTTPClient
from app.core.scope import ScopePolicy
from app.core.tls import TLS_FAILURE_PREFIX, UpstreamTLSPolicy
from app.engines.http import ScopedHTTPClient
from tests.tls_server import tls_server


async def test_client_verifies_by_default() -> None:
    """
    A self-signed upstream fails with the shared message and is remembered
    per host; the request never reaches the server.
    """

    with tls_server() as server:
        client = HTTPClient(timeout=10)

        try:
            response = await client.request('GET', f'{server.url}/scan')

        finally:
            await client.close()

        assert response['status_code'] == 0
        assert response['tls_error'] is True
        assert response['error'].startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.')
        assert set(client.tls_failures) == {'127.0.0.1'}
        assert server.received == []


async def test_client_honours_exceptions_and_ca_bundle() -> None:
    """
    A host exception and a trusted CA bundle both let the request through;
    the scope-checked client passes the policy on.
    """

    with tls_server() as server:
        policy = UpstreamTLSPolicy.build(insecure_hosts=['127.0.0.1'])
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=10, tls=policy)

        try:
            response = await client.request('GET', f'{server.url}/excepted')

        finally:
            await client.close()

        assert response['status_code'] == 200
        assert client.tls_failures == {}

    with tls_server(issued_by_ca=True) as server:
        client = HTTPClient(timeout=10, tls=UpstreamTLSPolicy.build(ca_bundle=server.ca_file))

        try:
            response = await client.request('GET', f'{server.url}/bundle')

        finally:
            await client.close()

        assert response['status_code'] == 200


def test_scan_records_tls_failures(client: TestClient, workspace: dict) -> None:
    """
    A scan against an unverifiable host completes and reports the failure
    in its log and in `result_summary.tls_failures`.
    """

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    base = '/api/v1/scans'

    with tls_server() as server:
        scan = client.post(base, json={
            'target_id': target['id'],
            'url':       f'{server.url}/',
            'config':    {'engines': ['crawler'], 'crawl': {'depth': 0, 'max_pages': 1}},
        }).json()

        deadline = time.time() + 60
        detail = {}

        while time.time() < deadline:
            detail = client.get(f'{base}/{scan["id"]}').json()

            if detail['status'] in {'completed', 'failed', 'cancelled'}:
                break

            time.sleep(0.1)

    failures = detail['result_summary']['tls_failures']

    assert list(failures) == ['127.0.0.1']
    assert failures['127.0.0.1'].startswith(f'{TLS_FAILURE_PREFIX}: self-signed certificate.')
    assert any(line['text'].startswith(TLS_FAILURE_PREFIX) and line['level'] == 'warn' for line in detail['log'])
