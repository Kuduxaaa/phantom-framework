"""
Scope policy.

A pure, dependency-free implementation of workspace scope rules shared by every
layer that must enforce scope: services (target creation, scan start), the
engines' HTTP client, and the proxy. Patterns are exact hosts, `*.`
suffixes, IP literals or CIDR ranges (`app.core.scope_patterns`), matched
against the bare host, or any of the first three with a port, matched
against host and port; out-of-scope patterns always win over in-scope
ones.

Rules saved by older versions may hold patterns that are no longer
accepted, such as `*example.com`. They stay conservative: an invalid
in-scope pattern matches nothing (scope can only shrink), while an invalid
out-of-scope pattern keeps its old shell-wildcard match (exclusions are
never dropped).

Scope is a switch the user turns on. Off, every host is allowed and the
rules only wait; on, the rules decide alone, so an empty or expired list
allows nothing instead of everything.
"""

import fnmatch
import ipaddress

from dataclasses import dataclass, field
from typing import Any, FrozenSet, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from app.core.scope_entries import UrlPrefix, parse_url
from app.core.scope_patterns import is_valid_scope_pattern, join_port, normalize_host, normalize_scope_pattern, pattern_matches, split_port


DEFAULT_PORTS = {'http': 80, 'ws': 80, 'https': 443, 'wss': 443}


def extract_host(value: str) -> str:
    """
    Reduce a URL, host:port or bare hostname to a normalized host.

    Args:
        value: Anything a user may type as a target (URL, host, wildcard).

    Returns:
        Lower-cased host without scheme, credentials, port, path or trailing dot;
        empty when there is none, so a malformed address is never in scope.
    """

    candidate = value.strip()
    literal = _ipv6(candidate)

    if literal is not None:
        return literal

    if '://' not in candidate:
        candidate = f'//{candidate}'

    try:
        host = (urlsplit(candidate).hostname or '').rstrip('.').lower()

    except ValueError:
        return ''

    return _to_ascii(host)


def _ipv6(value: str) -> Optional[str]:
    """
    A bare IPv6 address, with or without brackets, in its compressed form;
    None for anything else. Its colons would otherwise read as a port.
    """

    try:
        return ipaddress.IPv6Address(value.strip('[]')).compressed

    except ValueError:
        return None


def extract_port(value: str) -> Optional[int]:
    """
    The port a URL or `host:port` names: a URL without one uses its
    scheme's default, a bare host has none.
    """

    candidate = value.strip()

    if _ipv6(candidate) is not None:
        return None

    try:
        parts = urlsplit(candidate if '://' in candidate else f'//{candidate}')

        return parts.port or DEFAULT_PORTS.get(parts.scheme.lower())

    except ValueError:
        return None


def port_problem(value: str) -> Optional[str]:
    """
    Why the port of a URL or `host:port` cannot be one, or None.
    """

    candidate = value.strip()

    if _ipv6(candidate) is not None:
        return None

    try:
        urlsplit(candidate if '://' in candidate else f'//{candidate}').port

    except ValueError:
        return f'{value.strip()!r} has a port that is not a number from 0 to 65535'

    return None


def _to_ascii(host: str) -> str:
    """
    Convert an internationalised host name to its punycode form.

    Patterns and hosts are compared in the same (ASCII) form, so a Unicode
    out-of-scope pattern cannot be bypassed by the punycode spelling.

    Args:
        host: Lower-cased host, possibly with wildcards.

    Returns:
        ASCII host; the input unchanged if it cannot be encoded.
    """

    if host.isascii():
        return host

    labels = []

    for label in host.split('.'):
        try:
            labels.append(label if label.isascii() else label.encode('idna').decode('ascii'))

        except UnicodeError:
            return host

    return '.'.join(labels)


def _as_list(patterns: Any) -> List[str]:
    """
    Normalize a scope pattern field into a list of clean patterns.

    Args:
        patterns: A string, an iterable of strings, or None.

    Returns:
        Lower-cased, stripped, non-empty patterns.
    """

    if not patterns:
        return []

    if isinstance(patterns, str):
        patterns = [patterns]

    return [_to_ascii(p.strip().lower()) for p in patterns if p and p.strip()]


@dataclass(frozen=True)
class ScopePolicy:
    """
    Immutable in/out scope rules.

    Attributes:
        include: Patterns that put a host in scope.
        exclude: Patterns that take a host out of scope (take precedence).
        include_urls: URL prefixes in scope on hosts the patterns leave out.
        exclude_urls: URL prefixes out of scope (take precedence).
        enabled: Whether the rules apply; off, every host is allowed.
    """

    include:      Tuple[str, ...] = field(default_factory=tuple)
    exclude:      Tuple[str, ...] = field(default_factory=tuple)
    include_urls: Tuple[UrlPrefix, ...] = field(default_factory=tuple)
    exclude_urls: Tuple[UrlPrefix, ...] = field(default_factory=tuple)
    enabled:      bool = True

    @classmethod
    def from_rules(cls, rules: Mapping[str, Any] | None) -> 'ScopePolicy':
        """
        Build a policy from the `{"in": [...], "out": [...], "in_urls":
        [...], "out_urls": [...], "enabled": bool}` JSON shape. Rules that do
        not say are enabled; only an explicit false turns them off.

        Args:
            rules: Scope rules as stored on a workspace.

        Returns:
            ScopePolicy instance.
        """

        rules = rules or {}

        if rules.get('enabled') is False:
            return cls(enabled=False)

        return cls(
            include      = tuple(_as_list(rules.get('in'))),
            exclude      = tuple(_as_list(rules.get('out'))),
            include_urls = _prefixes(rules.get('in_urls')),
            exclude_urls = _prefixes(rules.get('out_urls')),
        )

    def _host(self, value: str) -> str:
        host = extract_host(value)

        return normalize_host(host) if host else ''

    def allows(self, value: str) -> bool:
        """
        Check whether a URL or host is in scope.

        A bare host is in scope when an include pattern matches it and no
        exclude pattern does. A URL is also checked against URL prefixes:
        an excluded prefix refuses it, and an included prefix admits it on
        a host the patterns leave out. A bare host is never admitted by a
        URL prefix or a pattern with a port alone, so a request must be
        checked with its URL.

        Args:
            value: URL, host or wildcard identifier.

        Returns:
            True when in scope.
        """

        host = self._host(value)
        port = extract_port(value)

        if not self.enabled:
            return bool(host)

        if not host or any(_excludes(pattern, host, port) for pattern in self.exclude):
            return False

        prefix = parse_url(value) if '://' in value else None

        if prefix is not None and any(item.covers(prefix) for item in self.exclude_urls):
            return False

        if any(_includes(pattern, host, port) for pattern in self.include):
            return True

        return prefix is not None and any(item.covers(prefix) for item in self.include_urls)

    def covers_host(self, value: str) -> bool:
        """
        Whether some part of a host is in scope: its patterns, or an
        included URL prefix on it. Given `host:port`, only that port
        counts. For records (targets, history flags, a Host header), never
        for deciding whether a request may go.
        """

        host = self._host(value)
        port = extract_port(value)

        if not self.enabled:
            return bool(host)

        if not host or any(_excludes(pattern, host, port) for pattern in self.exclude):
            return False

        if any(_includes(pattern, host, port, any_port=port is None) for pattern in self.include):
            return True

        return any(item.host == host and port in (None, item.port) for item in self.include_urls)

    def covers_exchange(self, method: str, url: str) -> bool:
        """
        Whether a request that was made counts as in scope: judged by its
        whole address, so an excluded path is out on a host that is in. A
        `CONNECT` names no path and is judged by its host.
        """

        return self.covers_host(url) if method.upper() == 'CONNECT' else self.allows(url)

    def refused_name(self, url: str) -> str:
        """
        What to call an address the scope refuses: the address itself when
        only its path is out, the host with its port when another port of
        it is in, else the host.
        """

        if self.covers_host(url):
            return url.partition('?')[0]

        host = extract_host(url)
        port = extract_port(url)

        return join_port(host, port) if host and port is not None and self.covers_host(host) else (host or url)

    @property
    def url_hosts(self) -> FrozenSet[str]:
        """
        Hosts some URL rule names, where the path decides too.
        """

        return frozenset(item.host for item in (*self.include_urls, *self.exclude_urls))

    @property
    def limits_ports(self) -> bool:
        """
        Whether any rule names a port, so a host alone does not decide.
        """

        return bool(self.include_urls) or any(split_port(pattern)[1] is not None for pattern in (*self.include, *self.exclude))

    def excludes_address(self, address: str) -> bool:
        """
        Whether a resolved address falls under an excluded IP or range, so
        an in-scope name pointing into an excluded network is refused.
        """

        host = normalize_host(address.strip('[]'))

        return bool(host) and any(_excludes(pattern, host) for pattern in self.exclude)

    def filter(self, values: Iterable[str]) -> List[str]:
        """
        Keep only the values that are in scope.

        Args:
            values: URLs or hosts.

        Returns:
            In-scope values in their original order.
        """

        return [value for value in values if self.allows(value)]


def _prefixes(values: Any) -> Tuple[UrlPrefix, ...]:
    """
    Parsed URL prefixes; unparsable ones are dropped (they authorise
    nothing).
    """

    found = [parse_url(str(value)) for value in values or [] if value]

    return tuple(prefix for prefix in found if prefix is not None)


def _includes(pattern: str, host: str, port: Optional[int] = None, any_port: bool = False) -> bool:
    """
    Whether an in-scope pattern covers a host; invalid patterns never do.

    Args:
        pattern: Stored pattern.
        host: Normalized host.
        port: The port asked for, None when unknown.
        any_port: Let a pattern with a port cover the host whatever the port.

    Returns:
        True when the pattern is valid and covers the host.
    """

    if not is_valid_scope_pattern(pattern):
        return False

    name, wanted = split_port(normalize_scope_pattern(pattern))

    return pattern_matches(name, host) and (wanted is None or any_port or wanted == port)


def _excludes(pattern: str, host: str, port: Optional[int] = None) -> bool:
    """
    Whether an out-of-scope pattern covers a host; invalid legacy patterns
    keep their shell-wildcard match.

    Args:
        pattern: Stored pattern.
        host: Normalized host.
        port: The port asked for, None when unknown.

    Returns:
        True when the pattern covers the host.
    """

    if not is_valid_scope_pattern(pattern):
        return fnmatch.fnmatchcase(host, pattern)

    name, wanted = split_port(normalize_scope_pattern(pattern))

    return pattern_matches(name, host) and wanted in (None, port)
