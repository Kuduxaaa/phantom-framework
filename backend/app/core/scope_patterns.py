"""
Scope patterns.

A scope pattern is one of:

- an exact host (`api.example.com`),
- a `*.` suffix (`*.example.com`: every name below `example.com`, not the
  apex itself; list the apex separately),
- an IP literal (`10.0.0.5`, `::1`),
- a CIDR range (`10.0.0.0/24`, `2001:db8::/32`),
- a host, `*.` suffix or IP literal with a port (`127.0.0.1:8098`,
  `[::1]:8443`): only that port, over http or https.

Nothing else is accepted when a workspace is saved, so a pattern can never
match more than the researcher wrote: `*example.com` would also match
`evilexample.com` and is refused. Matching ignores case, a trailing dot
and IPv6 brackets, and compares internationalised names in punycode.
"""

import ipaddress
import re
from typing import Optional, Tuple, Union


LABEL = re.compile(r'^(?!-)[a-z0-9_-]{1,63}(?<!-)$')
MAX_PATTERN_LENGTH = 253

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def split_port(pattern: str) -> Tuple[str, Optional[int]]:
    """
    A pattern without its port, and the port.

    Args:
        pattern: Host pattern, optionally ending in `:port`. An IPv6
            literal needs brackets before a port.

    Returns:
        (pattern, port), or (the pattern as given, None) without a port.
    """

    host, separator, port = pattern.rpartition(':')

    if not separator or not host or not port.isascii() or not port.isdigit() or not 0 < int(port) < 65536:
        return pattern, None

    if ':' in host and not (host.startswith('[') and host.endswith(']')):
        return pattern, None

    return host.strip('[]'), int(port)


def netloc(scheme: str, host: str, port: Optional[int]) -> str:
    """
    The authority of a URL: the host, with brackets around an IPv6
    literal, and the port unless it is the scheme's own.
    """

    if port is None or port == (443 if scheme in ('https', 'wss') else 80):
        return f'[{host}]' if ':' in host else host

    return join_port(host, port)


def join_port(host: str, port: Optional[int]) -> str:
    """
    `host:port`, with brackets around an IPv6 literal; the host alone
    without a port.
    """

    if port is None:
        return host

    return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'


def _ascii(name: str) -> str:
    """
    Punycode form of an internationalised name.

    Args:
        name: Lower-cased name.

    Returns:
        ASCII name; the input unchanged when it cannot be encoded.
    """

    if name.isascii():
        return name

    try:
        return '.'.join(label if label.isascii() else label.encode('idna').decode('ascii') for label in name.split('.'))

    except UnicodeError:
        return name


def normalize_host(host: str) -> str:
    """
    Canonical form of a host for comparison.

    Args:
        host: Host name or IP literal, optionally bracketed.

    Returns:
        Lower-case ASCII host without brackets or trailing dot; IP literals
        in their compressed form.
    """

    value = host.strip().lower().strip('[]').rstrip('.')

    try:
        return ipaddress.ip_address(value).compressed

    except ValueError:
        return _ascii(value)


def _valid_name(name: str) -> bool:
    """
    Whether every label of a DNS name is valid. A name cannot end in a
    number: clients read one that does as an IPv4 address.

    Args:
        name: Normalized name.

    Returns:
        True for a well-formed name.
    """

    labels = name.split('.')

    return bool(name) and len(name) <= MAX_PATTERN_LENGTH and not labels[-1].isdigit() and all(LABEL.match(label) for label in labels)


def _network(value: str) -> Optional[Network]:
    """
    Parse a CIDR range.

    Args:
        value: Candidate such as `10.0.0.0/24`.

    Returns:
        The network, or None when the value is not a CIDR range.
    """

    if '/' not in value:
        return None

    try:
        return ipaddress.ip_network(value, strict=False)

    except ValueError:
        return None


def normalize_scope_pattern(pattern: str) -> str:
    """
    Validate a scope pattern and return its canonical form.

    Args:
        pattern: Exact host, `*.` suffix, IP literal or CIDR range; all
            but a range optionally with a port.

    Returns:
        Canonical pattern.

    Raises:
        ValueError: With a short explanation when the pattern is not one of
            the accepted forms.
    """

    raw = (pattern or '').strip().lower()

    if not raw:
        raise ValueError('A scope pattern cannot be empty')

    host, port = split_port(raw)

    if port is not None:
        if '/' in host:
            raise ValueError(f'Invalid pattern {pattern!r}: a CIDR range cannot have a port')

        return join_port(normalize_scope_pattern(host), port)

    network = _network(raw)

    if network is not None:
        return network.compressed

    if raw.startswith('*.'):
        suffix = normalize_host(raw[2:])

        if '*' in suffix or not _valid_name(suffix) or _is_ip(suffix):
            raise ValueError(f'Invalid wildcard {pattern!r}: use "*.example.com"')

        return f'*.{suffix}'

    host = normalize_host(raw)

    if _is_ip(host):
        return host

    if '*' in host:
        raise ValueError(f'Invalid pattern {pattern!r}: a wildcard is only allowed as a leading "*."')

    if not _valid_name(host):
        raise ValueError(f'Invalid host {pattern!r}: give a host name, "*.domain", an IP or a CIDR range, without scheme or path')

    return host


def is_valid_scope_pattern(pattern: str) -> bool:
    """
    Whether a stored pattern is in the accepted form.

    Args:
        pattern: Stored pattern.

    Returns:
        True when `normalize_scope_pattern` accepts it.
    """

    try:
        normalize_scope_pattern(pattern)

    except ValueError:
        return False

    return True


def _is_ip(value: str) -> bool:
    """
    Whether a value is an IP literal.

    Args:
        value: Normalized host.

    Returns:
        True for IPv4 and IPv6 literals.
    """

    try:
        ipaddress.ip_address(value)

    except ValueError:
        return False

    return True


def pattern_matches(pattern: str, host: str) -> bool:
    """
    Whether a canonical pattern covers a host.

    A host given as a `*.` wildcard (a wildcard target) is covered by an
    equal wildcard or by a wider one (`*.a.example.com` by `*.example.com`).

    Args:
        pattern: Canonical pattern.
        host: Host to test, already normalized.

    Returns:
        True when the pattern covers the host.
    """

    network = _network(pattern)

    if network is not None:
        try:
            return ipaddress.ip_address(host) in network

        except ValueError:
            return False

    if pattern.startswith('*.'):
        suffix = pattern[1:]
        name = host[1:] if host.startswith('*.') else host

        return name.endswith(suffix) and len(name) > len(suffix) or host == pattern

    return host == pattern
