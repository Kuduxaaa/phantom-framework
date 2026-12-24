"""
Resolved addresses against excluded networks.

A name can be in scope while it resolves into a network the program
excludes (an internal range, a third party's addresses). When a workspace
excludes IP addresses or ranges, every request Phantom originates checks
what the name resolves to now and is refused if any address is
excluded. Resolutions are cached for a minute; a name that does not
resolve is left to fail on its own.
"""

import asyncio
import ipaddress
import socket
import time

from typing import Dict, FrozenSet, Optional, Tuple

from app.core.scope import ScopePolicy
from app.core.scope_patterns import normalize_scope_pattern


TTL = 60.0

_cache: Dict[str, Tuple[float, FrozenSet[str]]] = {}


def has_network_exclusions(policy: ScopePolicy) -> bool:
    """
    Whether the policy excludes any IP address or range.
    """

    for pattern in policy.exclude:
        try:
            ipaddress.ip_network(normalize_scope_pattern(pattern).strip('[]'), strict=False)
            return True

        except ValueError:
            continue

    return False


def resolve(host: str) -> FrozenSet[str]:
    """
    Addresses of a name, cached; empty when it does not resolve.
    """

    now = time.monotonic()
    cached = _cache.get(host)

    if cached is not None and now - cached[0] < TTL:
        return cached[1]

    try:
        found = frozenset(str(info[4][0]).split('%', 1)[0] for info in socket.getaddrinfo(host, None))

    except (OSError, UnicodeError):
        found = frozenset()

    if len(_cache) > 2048:
        _cache.clear()

    _cache[host] = (now, found)

    return found


async def resolved_refusal(policy: ScopePolicy, host: str) -> Optional[str]:
    """
    Why a request to a host is refused because of where it resolves, or
    None.

    Args:
        policy: The workspace's scope.
        host: Destination host, without brackets or port.
    """

    if not host or not has_network_exclusions(policy):
        return None

    name = host.strip('[]').lower()

    try:
        ipaddress.ip_address(name)
        return f'{name} is in an excluded network' if policy.excludes_address(name) else None

    except ValueError:
        pass

    addresses = await asyncio.to_thread(resolve, name)
    excluded = sorted(address for address in addresses if policy.excludes_address(address))

    return f'{name} resolves to {excluded[0]}, which is in an excluded network' if excluded else None
