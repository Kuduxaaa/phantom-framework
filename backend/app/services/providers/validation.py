"""
Checking a provider's endpoint when it is configured.

A remote provider's base URL must pass the remote egress rule (https, and
a literal address must be public). A local provider's authorisation is
the exact host and port of its base URL, which the user must confirm
(`local_confirmed`) whenever they change; the host must be a name or a
loopback or private address. Phantom's own ports are refused either way.
"""

from dataclasses import dataclass
from typing import FrozenSet, Optional
from urllib.parse import urlsplit

from app.core.agents.egress import DEFAULT_PORTS, EgressRule, check_url, local_host_allowed
from app.core.exceptions import EgressRefusedError, InvalidValueError
from app.core.workstation import is_loopback


@dataclass(frozen=True)
class Authorised:
    """
    A checked endpoint.

    Attributes:
        base_url: Base URL without a trailing slash.
        mode: `remote` or `local`.
        host: Authorised host (local only).
        port: Authorised port (local only).
    """

    base_url: str
    mode:     str
    host:     Optional[str] = None
    port:     Optional[int] = None


def checked_endpoint(
    base_url:      str,
    mode:          str,
    confirmed:     bool,
    refused_ports: FrozenSet[int],
    current:       Optional[Authorised] = None,
) -> Authorised:
    """
    Validate a base URL for a mode.

    Args:
        base_url: URL typed by the user.
        mode: `remote` or `local`.
        confirmed: The user confirmed the exact host and port (local).
        refused_ports: Phantom's own API and proxy ports.
        current: The authorisation stored now (an unchanged local host
            and port need no new confirmation).

    Returns:
        The endpoint to store.

    Raises:
        InvalidValueError: The URL is malformed, refused by the egress
            rule, or a local host and port were not confirmed.
    """

    url = base_url.strip().rstrip('/')
    parts = urlsplit(url)
    scheme = (parts.scheme or '').lower()
    host = (parts.hostname or '').lower().rstrip('.')

    try:
        port = parts.port or DEFAULT_PORTS.get(scheme)

    except ValueError:
        raise InvalidValueError('The port is not valid', details={'field': 'base_url'}) from None

    if scheme not in DEFAULT_PORTS or not host or port is None:
        raise InvalidValueError('Enter a full http(s) URL, e.g. https://api.example.com/v1', details={'field': 'base_url'})

    if parts.query or parts.fragment:
        raise InvalidValueError('The base URL cannot carry a query or fragment', details={'field': 'base_url'})

    if mode == 'local':
        if not local_host_allowed(host):
            raise InvalidValueError('A local provider must be on a loopback or private address', details={'field': 'base_url', 'reason': 'not_local'})

        unchanged = current is not None and current.mode == 'local' and current.host == host and current.port == port

        if not confirmed and not unchanged:
            raise InvalidValueError(f'Confirm that Phantom may connect to {host}:{port}', details={'field': 'local_confirmed', 'host': host, 'port': port})

        rule = EgressRule('local', host, port, refused_ports)
    else:
        rule = EgressRule('remote', refused_ports=refused_ports)

    if port in refused_ports and is_loopback(host):
        raise InvalidValueError("Providers cannot use Phantom's own API or proxy port", details={'field': 'base_url', 'reason': 'own_port'})

    try:
        check_url(url, rule)

    except EgressRefusedError as error:
        raise InvalidValueError(error.message, details={'field': 'base_url', **(error.details or {})}) from None

    if mode == 'local':
        return Authorised(url, 'local', host, port)

    return Authorised(url, 'remote')
