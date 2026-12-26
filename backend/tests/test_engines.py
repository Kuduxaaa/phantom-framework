"""
Engine-level tests: scope enforcement in the engines' HTTP client.
"""

from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient


async def test_redirect_to_out_of_scope_host_is_not_followed(lab_server: str) -> None:
    """
    An in-scope open redirect cannot bounce a scan request to another host.
    """

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), follow_redirects=True, timeout=5)

    try:
        response = await client.request('GET', f'{lab_server}/redirect?to=http://169.254.169.254/latest/meta-data')

    finally:
        await client.close()

    assert response['status_code'] == 302
    assert client.blocked_hosts == {'169.254.169.254'}
    assert client.outside_hosts == set(), 'the request named the host itself, so the site did not lead there'


async def test_in_scope_redirect_is_followed(lab_server: str) -> None:
    """
    Redirects that stay in scope are followed when the scan asks for it.
    """

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), follow_redirects=True, timeout=5)

    try:
        response = await client.request('GET', f'{lab_server}/redirect?to=/search?q=landed')

    finally:
        await client.close()

    assert response['status_code'] == 200
    assert 'landed' in response['body']
    assert client.blocked_hosts == set()


async def test_out_of_scope_request_never_leaves() -> None:
    """
    Requests to out-of-scope hosts are refused before any connection.
    """

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['example.com']}), timeout=1)

    try:
        response = await client.request('GET', 'http://example.com.evil.test/')

    finally:
        await client.close()

    assert response['blocked'] is True
    assert client.blocked_hosts == {'example.com.evil.test'}
    assert client.outside_hosts == {'example.com.evil.test'}
