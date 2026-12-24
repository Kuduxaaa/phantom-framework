"""
Private execution environments (`docs/guides/execution-environments.md`).

An execution environment is a scan worker the user approved to run in a
network Phantom itself cannot or should not reach (an internal segment,
a customer's lab). It has its own identity, a token of the form
`phx_...` shown once and stored only as its SHA-256, the workspace it may
scan, and the networks it may send requests to. The worker checks every
destination against those networks before sending, on top of the workspace's
scope and engagement rules.
"""

import hashlib
import hmac
import ipaddress
import secrets

from typing import Iterable, List, Sequence, Union


PREFIX = 'phx_'
MAX_NETWORKS = 32

Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def new_token() -> str:
    """
    A new worker token.
    """

    return PREFIX + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def same_token(token: str, stored_hash: str) -> bool:
    return hmac.compare_digest(token_hash(token), stored_hash)


def parse_networks(values: Iterable[str]) -> List[str]:
    """
    Networks as canonical CIDR strings.

    Raises:
        ValueError: Empty, too many, or not a network.
    """

    networks: List[str] = []

    for value in values:
        try:
            networks.append(str(ipaddress.ip_network(str(value).strip(), strict=False)))

        except ValueError:
            raise ValueError(f'{value!r} is not a network such as 10.20.0.0/16 or 192.168.1.10') from None

    if not networks:
        raise ValueError('List at least one network the environment may reach')

    if len(networks) > MAX_NETWORKS:
        raise ValueError(f'At most {MAX_NETWORKS} networks')

    return sorted(set(networks))


def allows(networks: Sequence[str], address: str) -> bool:
    """
    Whether an address is inside one of the networks.
    """

    try:
        ip = ipaddress.ip_address(address.strip('[]').split('%', 1)[0])

    except ValueError:
        return False

    return any(ip in ipaddress.ip_network(network) for network in networks)
