"""
Strict scope patterns, conservative handling of legacy patterns, and the
IPv6-aware Host check.
"""

import pytest
from fastapi.testclient import TestClient

from app.api.trusted_hosts import host_of
from app.core.scope import ScopePolicy
from app.core.scope_patterns import normalize_scope_pattern


@pytest.mark.parametrize('pattern, canonical', [
    ('Example.COM.', 'example.com'),
    ('*.Example.com', '*.example.com'),
    ('10.0.0.5', '10.0.0.5'),
    ('[::1]', '::1'),
    ('10.0.0.7/24', '10.0.0.0/24'),
    ('2001:db8::/32', '2001:db8::/32'),
    ('bücher.de', 'xn--bcher-kva.de'),
    ('Example.com:8443', 'example.com:8443'),
    ('*.example.com:8080', '*.example.com:8080'),
    ('127.0.0.1:8098', '127.0.0.1:8098'),
    ('[::1]:8000', '[::1]:8000'),
    ('2001:db8::1:80', '2001:db8::1:80'),
])
def test_accepted_patterns_are_canonical(pattern: str, canonical: str) -> None:
    """
    Hosts, `*.` suffixes, IP literals and CIDR ranges are accepted and
    stored canonically.
    """

    assert normalize_scope_pattern(pattern) == canonical


@pytest.mark.parametrize('pattern', ['', '*example.com', 'a.*.example.com', '*', 'https://example.com', 'example.com:0', 'example.com:70000', '10.0.0.0/24:80', 'example.com/path', '*.10.0.0.1', '127.0.0.1127.0.0.1', '10.0.0', 'host.42'])
def test_wider_or_malformed_patterns_are_refused(pattern: str) -> None:
    """
    Patterns that could match more than written are refused.
    """

    with pytest.raises(ValueError):
        normalize_scope_pattern(pattern)


def test_matching_is_exact() -> None:
    """
    `*.` covers subdomains only, exact hosts match only themselves, CIDR
    ranges match addresses inside them, and exclusions win.
    """

    policy = ScopePolicy.from_rules({'in': ['example.com', '*.example.com', '10.0.0.0/24', '::1'], 'out': ['admin.example.com']})

    assert policy.allows('https://example.com/')
    assert policy.allows('https://a.b.example.com/x')
    assert not policy.allows('https://evilexample.com/')
    assert not policy.allows('https://example.com.evil.net/')
    assert not policy.allows('https://admin.example.com/')
    assert policy.allows('http://10.0.0.42:8080/')
    assert not policy.allows('http://10.0.1.1/')
    assert policy.allows('http://[::1]:8000/')
    assert policy.allows('*.api.example.com')


def test_a_port_narrows_a_pattern() -> None:
    """
    A pattern with a port covers only that port on any scheme, a bare
    host is never enough to send, and an excluded port leaves the rest.
    """

    policy = ScopePolicy.from_rules({'in': ['127.0.0.1:8098', '*.example.com:443', '[::1]:8000', 'open.test'], 'out': ['open.test:22']})

    assert policy.allows('http://127.0.0.1:8098/a') and policy.allows('https://127.0.0.1:8098/')
    assert not policy.allows('http://127.0.0.1/') and not policy.allows('http://127.0.0.1:80980/')
    assert not policy.allows('127.0.0.1') and policy.covers_host('127.0.0.1')
    assert policy.covers_host('127.0.0.1:8098') and not policy.covers_host('127.0.0.1:9000')
    assert policy.allows('https://a.example.com/') and not policy.allows('http://a.example.com/')
    assert policy.allows('http://[::1]:8000/') and not policy.allows('http://[::1]:8001/')
    assert policy.allows('http://open.test:8080/') and not policy.allows('http://open.test:22/')
    assert policy.covers_host('open.test') and not policy.covers_host('open.test:22')


def test_legacy_patterns_are_conservative() -> None:
    """
    A stored legacy include no longer widens scope; a legacy exclude still
    excludes.
    """

    policy = ScopePolicy.from_rules({'in': ['*example.com', 'example.org', '*.example.org'], 'out': ['*admin*']})

    assert not policy.allows('https://evilexample.com/')
    assert not policy.allows('https://example.com/')
    assert policy.allows('https://www.example.org/')
    assert not policy.allows('https://admin.example.org/')


def test_workspace_scope_is_validated_and_canonical(client: TestClient) -> None:
    """
    Saving a workspace refuses invalid patterns with their index and stores
    canonical, de-duplicated patterns.
    """

    refused = client.patch('/api/v1/workspace', json={'name': 'Bad', 'target_domain': 'example.com', 'scope_rules': {'in': ['example.com', '*example.com']}})

    assert refused.status_code == 422
    assert refused.json()['error']['details']['errors'][0]['loc'][-3:] == ['scope_rules', 'in', 1]

    created = client.patch('/api/v1/workspace', json={
        'name':          'Good',
        'target_domain': 'example.com',
        'scope_rules':   {'in': ['Example.com', 'example.com', '*.example.com', '10.0.0.7/24'], 'out': ['[::1]']},
    })

    assert created.status_code == 200, created.text
    assert created.json()['scope_rules'] == {'in': ['*.example.com', '10.0.0.0/24', 'example.com'], 'out': ['::1'], 'in_urls': [], 'out_urls': []}


@pytest.mark.parametrize('header, host', [
    ('localhost:8000', 'localhost'),
    ('127.0.0.1', '127.0.0.1'),
    ('[::1]:8000', '[::1]'),
    ('[::1]', '[::1]'),
    ('[::1', None),
    ('[::1]x', None),
    ('evil.test:abc', None),
])
def test_host_header_parsing(header: str, host) -> None:
    """
    IPv6 literals keep their brackets; malformed headers are refused.
    """

    assert host_of(header) == host


def test_ipv6_loopback_host_is_accepted(client: TestClient) -> None:
    """
    The API answers on the IPv6 loopback and still refuses unknown hosts.
    """

    assert client.get('/api/v1/system/health', headers={'host': '[::1]:8000'}).status_code == 200
    assert client.get('/api/v1/system/health', headers={'host': 'rebind.attacker.test'}).status_code == 400
