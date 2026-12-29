"""
Host patterns for upstream TLS verification exceptions.

A pattern is either an exact host (a DNS name or an IP address literal) or
a `*.` suffix pattern. `*.example.com` matches every name below
`example.com` (`a.example.com`, `a.b.example.com`) but not `example.com`
itself; list the apex separately when it needs an exception too. Matching
ignores case, a trailing dot and IPv6 brackets, and compares
internationalised names in punycode, as scope patterns do. Nothing else is accepted:
no other wildcards, schemes, ports or paths, so an exception can never be
wider than the researcher wrote.
"""

from typing import Optional

from app.core.scope_patterns import is_ip, normalize_host, valid_name


def normalize_pattern(pattern: str) -> str:
    """
    Validate an exception pattern and return its canonical form.

    Args:
        pattern: Exact host, IP literal or `*.suffix` pattern.

    Returns:
        Canonical pattern.

    Raises:
        ValueError: If the pattern is not one of the accepted forms.
    """

    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError('A host pattern cannot be empty')

    raw = pattern.strip()

    if raw.startswith('*.'):
        suffix = normalize_host(raw[2:])

        if '*' in suffix or not valid_name(suffix) or is_ip(suffix):
            raise ValueError(f'Invalid wildcard pattern {raw!r}: use "*.example.com"')

        return f'*.{suffix}'

    host = normalize_host(raw)

    if is_ip(host):
        return host

    if '*' in host:
        raise ValueError(f'Invalid pattern {raw!r}: a wildcard is only allowed as a leading "*."')

    if not valid_name(host):
        raise ValueError(f'Invalid host {raw!r}: give a host name or IP address, without scheme, port or path')

    return host


def matches(pattern: str, host: str) -> bool:
    """
    Whether a canonical pattern covers a host.

    Args:
        pattern: Canonical pattern from `normalize_pattern`.
        host: Host of the upstream connection.

    Returns:
        True for an exact match or a name below a `*.` suffix.
    """

    value = normalize_host(host)

    if pattern.startswith('*.'):
        return value.endswith(pattern[1:]) and not is_ip(value)

    return value == pattern


def first_match(patterns, host: str) -> Optional[str]:
    """
    The first pattern that covers a host.

    Args:
        patterns: Canonical patterns.
        host: Host of the upstream connection.

    Returns:
        The matching pattern, or None.
    """

    for pattern in patterns:
        if matches(pattern, host):
            return pattern

    return None
