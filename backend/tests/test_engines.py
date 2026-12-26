"""
Engine-level tests: scope enforcement in the engines' HTTP client.
"""

import pytest

from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient, _same_port


@pytest.mark.parametrize('start, target, allowed', [
    ('http://a.test:9320/', 'http://a.test/', False),
    ('http://a.test:8080/', 'http://a.test:9000/', False),
    ('http://a.test:8080/', 'http://a.test:8080/x', True),
    ('http://a.test/', 'https://a.test/', True),
    ('https://a.test/', 'http://a.test/', True),
    ('http://a.test/', 'http://a.test:8080/', False),
    ('http://a.test:443/', 'https://a.test/', True),
])
def test_a_redirect_keeps_the_starting_port(start: str, target: str, allowed: bool) -> None:
    assert _same_port(target, start) is allowed


async def test_redirect_to_another_port_of_an_in_scope_host_is_not_followed(lab_server: str) -> None:
    """
    An open redirect cannot bounce the scan to a different service on a
    non-default port of the same, in-scope host.
    """

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), follow_redirects=True, start=lab_server, timeout=5)

    try:
        response = await client.request('GET', f'{lab_server}/redirect?to=http://127.0.0.1:9/')

    finally:
        await client.close()

    assert response['status_code'] == 302
    assert client.off_port == {'127.0.0.1:9'}
    assert client.blocked_hosts == {'127.0.0.1'}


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
