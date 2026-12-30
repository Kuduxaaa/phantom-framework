"""
The HTTP client every adapter uses: provider traffic leaves Phantom only
through the egress guard (`app.core.agents.egress`).

- `GuardedBackend` resolves the host of each new connection, checks every
  address it resolved to and connects to a checked address, so the
  decision is made on the address actually used; TLS still verifies the
  host name.
- Connections are never kept alive, so every request resolves again
  (DNS rebinding cannot reuse an old answer).
- Environment proxies are ignored (`trust_env=False`) and no proxy is
  configured, so provider traffic never goes through Phantom's own
  interception proxy; redirects are never followed.
"""

import asyncio
import socket
import ssl

from typing import Awaitable, Callable, Iterable, List, Optional

import certifi
import httpcore
import httpx

from app.core.agents.egress import EgressRule, check_address, check_url, literal_address


Resolver = Callable[[str, int], Awaitable[List[str]]]


async def system_resolve(host: str, port: int) -> List[str]:
    """
    The addresses of a host, from the system resolver.
    """

    literal = literal_address(host)

    if literal is not None:
        return [str(literal)]

    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)

    return list(dict.fromkeys(info[4][0] for info in infos))


class GuardedBackend(httpcore.AsyncNetworkBackend):
    """
    A network backend that connects only to addresses the rule allows.

    Attributes:
        rule: Egress rule of the provider.
        resolve: Resolver (the system's; tests pass their own).
    """

    def __init__(self, rule: EgressRule, resolve: Optional[Resolver] = None):
        self.rule = rule
        self.resolve = resolve or system_resolve
        self.inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host:           str,
        port:           int,
        timeout:        Optional[float] = None,
        local_address:  Optional[str] = None,
        socket_options: Optional[Iterable] = None,
    ) -> httpcore.AsyncNetworkStream:
        """
        Resolve, check every address, connect to the first one.

        Raises:
            EgressRefusedError: An address is not allowed.
            httpcore.ConnectError: Nothing resolved.
        """

        name = host.decode() if isinstance(host, bytes) else host

        try:
            addresses = await self.resolve(name.strip('[]'), port)

        except (OSError, UnicodeError) as error:
            raise httpcore.ConnectError(f'{name} did not resolve') from error

        if not addresses:
            raise httpcore.ConnectError(f'{name} did not resolve')

        for address in addresses:
            check_address(address, port, self.rule)

        return await self.inner.connect_tcp(addresses[0], port, timeout=timeout, local_address=local_address, socket_options=socket_options)

    async def connect_unix_socket(self, path: str, timeout: Optional[float] = None, socket_options: Optional[Iterable] = None) -> httpcore.AsyncNetworkStream:
        """
        Unix sockets are never used for providers.

        Raises:
            httpcore.ConnectError: Always.
        """

        raise httpcore.ConnectError('Unix sockets are not allowed for providers')

    async def sleep(self, seconds: float) -> None:
        """
        Sleep (used by the connection pool).
        """

        await self.inner.sleep(seconds)


class GuardedTransport(httpx.AsyncHTTPTransport):
    """
    httpx transport over the guarded backend, without keep-alive.
    """

    def __init__(self, rule: EgressRule, resolve: Optional[Resolver] = None):
        super().__init__(trust_env=False)

        self._pool = httpcore.AsyncConnectionPool(
            ssl_context               = ssl.create_default_context(cafile=certifi.where()),
            max_connections           = 4,
            max_keepalive_connections = 0,
            network_backend           = GuardedBackend(rule, resolve),
        )


def guarded_client(base_url: str, rule: EgressRule, timeout: float, resolve: Optional[Resolver] = None) -> httpx.AsyncClient:
    """
    A client for one provider; the base URL is checked first.

    Args:
        base_url: Provider API base URL.
        rule: Its egress rule.
        timeout: Request timeout in seconds (connect and between bytes).
        resolve: Resolver override (tests).

    Raises:
        EgressRefusedError: The URL is refused.
    """

    check_url(base_url, rule)

    async def checked(request: httpx.Request) -> None:
        """
        Check every request URL, not only the base.
        """

        check_url(str(request.url), rule)

    return httpx.AsyncClient(
        transport        = GuardedTransport(rule, resolve),
        timeout          = httpx.Timeout(timeout, connect=min(timeout, 15.0)),
        follow_redirects = False,
        trust_env        = False,
        event_hooks      = {'request': [checked]},
    )
