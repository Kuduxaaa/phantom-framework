"""
Scope policy unit tests.
"""

import pytest

from app.core.scope import ScopePolicy, extract_host, extract_port


POLICY = ScopePolicy.from_rules({'in': ['example.com', '*.example.com'], 'out': ['dev.example.com']})


@pytest.mark.parametrize('value, host', [
    ('https://API.Example.com:8443/path?q=1', 'api.example.com'),
    ('example.com.', 'example.com'),
    ('*.example.com', '*.example.com'),
    ('user:pass@example.com', 'example.com'),
    ('', ''),
])
def test_extract_host(value: str, host: str) -> None:
    """
    Hosts are normalised from URLs, host:port and wildcard identifiers.
    """

    assert extract_host(value) == host


@pytest.mark.parametrize('value, allowed', [
    ('example.com', True),
    ('https://api.example.com/x', True),
    ('dev.example.com', False),
    ('example.com.evil.com', False),
    ('evil.com', False),
    ('', False),
])
def test_scope_policy(value: str, allowed: bool) -> None:
    """
    Out-of-scope patterns win and look-alike domains are rejected.
    """

    assert POLICY.allows(value) is allowed


def test_bare_ipv6_addresses_are_hosts() -> None:
    """
    The colons of an IPv6 address are not read as a port.
    """

    policy = ScopePolicy.from_rules({'in': ['2001:db8::/32', '::1']})

    assert extract_host('2001:DB8::5') == '2001:db8::5' and extract_port('2001:db8::5') is None
    assert extract_host('[::1]') == '::1' and extract_host('http://[::1]:8443/x') == '::1' and extract_port('[::1]:8443') == 8443
    assert policy.allows('2001:db8::5') and policy.allows('http://[::1]:8080/') and policy.covers_host('[::1]:8080')
    assert not policy.allows('2001:db9::5')
