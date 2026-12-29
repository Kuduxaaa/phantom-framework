"""
Requests an agent may not send through the workstation.

Replay, intercept edits, Repeater and Intruder let an agent choose where
a request goes. The REST API serves the interface on this machine
without a credential, so a request an agent sends to it would act as the
user: mint tokens, purge files, change policies.
Every path of the API (`/api/v1/...`) and of the MCP endpoint (`/mcp`)
is therefore refused when the destination is this machine: a loopback
or unspecified address, an address of one of its interfaces, or a name
that resolves to either. Paths are compared after percent-decoding and
normalisation, as the server would route them. A lab application on
this machine under the same paths can still be driven by the user.
"""

import ipaddress
import posixpath
import re
import socket
import time

from typing import Dict, FrozenSet, Optional, Tuple
from urllib.parse import unquote, urlsplit

from app.core.exceptions import InvalidValueError, PermissionDeniedError


RESOLVE_TTL = 60.0

_resolved: Dict[str, Tuple[float, bool]] = {}

_interfaces: Tuple[float, FrozenSet[str]] = (0.0, frozenset())


def literal_local(name: str) -> Optional[bool]:
    """
    Whether a literal name or address is this machine; None for a name
    that needs resolving.
    """

    if name == 'localhost' or name.endswith('.localhost'):
        return True

    try:
        address = ipaddress.ip_address(name)

    except ValueError:
        return None

    if address.is_loopback or address.is_unspecified:
        return True

    mapped = getattr(address, 'ipv4_mapped', None)

    if mapped is not None and (mapped.is_loopback or mapped.is_unspecified):
        return True

    return str(mapped or address) in interface_addresses()


def is_loopback(host: str) -> bool:
    """
    Whether a host name or address literally refers to this machine
    (localhost names, loopback or unspecified addresses), without
    resolving it.

    Args:
        host: Host from a URL, without brackets.

    Returns:
        True for localhost names and loopback or unspecified addresses.
    """

    name = host.strip('[]').lower().rstrip('.')

    if name == 'localhost' or name.endswith('.localhost'):
        return True

    try:
        address = ipaddress.ip_address(name)

    except ValueError:
        return False

    return address.is_loopback or address.is_unspecified


def interface_addresses() -> FrozenSet[str]:
    """
    Addresses of this machine's interfaces, refreshed every minute.
    """

    global _interfaces

    now = time.monotonic()

    if now - _interfaces[0] < RESOLVE_TTL:
        return _interfaces[1]

    found = set()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            found.add(str(info[4][0]).split('%', 1)[0])

    except OSError:
        pass

    _interfaces = (now, frozenset(found))

    return _interfaces[1]


def is_local(host: str) -> bool:
    """
    Whether a host is this machine, resolving names (cached for a minute).
    A name that does not resolve is not local: nothing can be sent to it.

    Args:
        host: Host from a URL, with or without brackets.

    Returns:
        True when the host or any address it resolves to is this machine.
    """

    name = host.strip('[]').lower().rstrip('.')
    literal = literal_local(name)

    if literal is not None:
        return literal

    now = time.monotonic()
    cached = _resolved.get(name)

    if cached is not None and now - cached[0] < RESOLVE_TTL:
        return cached[1]

    try:
        addresses = {str(info[4][0]).split('%', 1)[0] for info in socket.getaddrinfo(name, None)}

    except (OSError, UnicodeError):
        addresses = set()

    local = any(literal_local(address) for address in addresses)

    if len(_resolved) > 1024:
        _resolved.clear()

    _resolved[name] = (now, local)

    return local


def routed_path(path: str) -> str:
    """
    A path as the server routes it: percent-decoded until stable,
    backslashes as slashes, repeated slashes and dot segments collapsed.
    """

    current = path or '/'

    for _ in range(4):
        decoded = unquote(current)

        if decoded == current:
            break

        current = decoded

    current = re.sub(r'/+', '/', current.replace('\\', '/'))

    return posixpath.normpath(current) if current not in ('', '/') else '/'


def refuse_workstation_control(url: str, api_prefix: str) -> None:
    """
    Refuse a request that would reach the workstation's own API or MCP
    endpoint.

    Args:
        url: Destination URL chosen by the agent.
        api_prefix: REST API prefix, e.g. `/api/v1`.

    Raises:
        PermissionDeniedError: The URL targets a path of the API or of
            `/mcp` on this machine.
        InvalidValueError: The URL cannot be parsed.
    """

    try:
        parts = urlsplit(url)

    except ValueError as error:
        raise InvalidValueError(f'Invalid URL: {error}', details={'field': 'url'}) from error

    path = routed_path(parts.path)
    prefixes = {api_prefix.rstrip('/'), '/mcp'}
    guarded = any(path == prefix or path.startswith(f'{prefix}/') for prefix in prefixes)

    if guarded and is_local(parts.hostname or ''):
        raise PermissionDeniedError(
            "Agents cannot send requests to the workstation's own API or MCP endpoint",
            details = {'url_path': path},
        )
