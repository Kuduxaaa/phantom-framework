"""
The scope-bound egress of an operations sandbox
(`docs/design/engagement-sandbox.md`, phase 2).

A foothold or a tool inside the sandbox runs code Phantom does not drive, so
scope cannot be enforced by vetting each command as the proof sandbox does. It
is enforced at the only place that code cannot argue with: the way out. The
sandbox is given one route, a forward proxy that is **default-deny** — a
connection is refused unless the engagement's own scope allows that host and
port — and nothing else has a route at all.

The proxy is the same scope authority the rest of Phantom obeys
(`app.core.scope.ScopePolicy`): a host out of scope, a resolved address in an
excluded network, a host whose scope is written as URL paths (which a tunnel
cannot keep to), the host Phantom runs on, or one of Phantom's own ports is
refused. A name is resolved once and the connection is pinned to that address,
so a later re-resolution cannot point an in-scope name at an out-of-scope host.
While the emergency stop is on, nothing is allowed out.

Only `CONNECT` is carried — enough for HTTP, HTTPS and anything a client
tunnels, and the portable choice across Docker hosts; raw sockets and other
protocols are a later, opt-in mode. Everything about *using* this from a
container — the internal network, pointing the container at the proxy, and
making sure it has no other route — is the next step; this module is the guard
and the proxy, with no Docker in it, so the rule it enforces is tested on its
own.
"""

import asyncio
import ipaddress

from dataclasses import dataclass
from typing import Callable, FrozenSet, List, Optional

from app.core.scope import ScopePolicy, extract_port
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolve as resolve_host
from app.utils.logger import logger


HEADER_LIMIT = 16_384
"""Most bytes of the CONNECT request line and headers read before a refusal."""

READ_TIMEOUT = 15.0

DIAL_TIMEOUT = 15.0

Resolver = Callable[[str], FrozenSet[str]]


@dataclass(frozen=True)
class Decision:
    """
    Whether a connection out may be made, and where to.

    Attributes:
        allowed: Whether it is permitted.
        host: The pinned address to dial — the one the name resolved to, so the
            connection goes exactly where the check passed; None when refused.
        port: The port to dial.
        reason: Why it was refused, for the proxy's reply and the log.
    """

    allowed: bool
    host:    Optional[str] = None
    port:    Optional[int] = None
    reason:  Optional[str] = None


class EgressGuard:
    """
    The decision the proxy asks of every connection: default-deny, against the
    engagement's scope. Pure but for resolving a name, which it does off the
    event loop; hand it a resolver in a test.
    """

    def __init__(
        self,
        policy:    ScopePolicy,
        *,
        own_ports: FrozenSet[int] = frozenset(),
        halted:    Callable[[], bool] = lambda: False,
        resolver:  Resolver = resolve_host,
    ):
        self._policy = policy
        self._own_ports = own_ports
        self._halted = halted
        self._resolve = resolver

    async def decide(self, host: str, port: Optional[int]) -> Decision:
        """
        Whether the sandbox may connect to ``host:port``, and the address to
        dial when it may.
        """

        if self._halted():
            return Decision(False, reason='the emergency stop is on')

        host = (host or '').strip().strip('[]').lower()

        if not host or port is None or not 0 < port < 65536:
            return Decision(False, reason='a host and port are required')

        if port in self._own_ports:
            return Decision(False, reason=f"port {port} is Phantom's own")

        address = join_port(host, port)

        if not self._policy.allows(address):
            return Decision(False, reason=f'{self._policy.refused_name(address)} is out of scope')

        if host in self._policy.url_hosts:
            return Decision(False, reason=f'{host} is scoped by URL path, which a tunnel cannot keep to')

        pinned = await self._pinned(host)

        if pinned.reason is not None:
            return pinned

        return Decision(True, host=pinned.host, port=port)

    async def _pinned(self, host: str) -> Decision:
        """
        The address to dial for a host: itself when it is a literal, else one it
        resolves to. Refused when it does not resolve, resolves into an excluded
        network, or points at the machine Phantom runs on (a pivot to the host).
        """

        try:
            ipaddress.ip_address(host)
            addresses: List[str] = [host]

        except ValueError:
            addresses = sorted(await asyncio.to_thread(self._resolve, host))

            if not addresses:
                return Decision(False, reason=f'{host} does not resolve')

        pinned: Optional[str] = None

        for address in addresses:
            parsed = ipaddress.ip_address(address)

            if parsed.is_loopback or parsed.is_unspecified or parsed.is_link_local:
                return Decision(False, reason=f'{host} resolves to {address}, the machine Phantom runs on')

            if self._policy.excludes_address(address):
                return Decision(False, reason=f'{host} resolves to {address}, in an excluded network')

            pinned = pinned or address

        return Decision(True, host=pinned)


class EgressProxy:
    """
    A forward proxy that lets a connection out only when the guard allows it.

    It speaks `CONNECT` alone: the client asks for a host and port, and on an
    allow the proxy opens the pinned connection and relays bytes both ways
    blind; on a refusal it answers with the reason and closes. Anything that is
    not a `CONNECT` is refused.
    """

    def __init__(self, guard: EgressGuard, *, host: str = '127.0.0.1', port: int = 0):
        self._guard = guard
        self._host = host
        self._port = port
        self._server: Optional[asyncio.AbstractServer] = None

    @property
    def port(self) -> int:
        """
        The port it listens on, known once it has started.
        """

        if self._server is None:
            raise RuntimeError('the egress proxy is not running')

        return self._server.sockets[0].getsockname()[1]

    async def start(self) -> 'EgressProxy':
        self._server = await asyncio.start_server(self._handle, self._host, self._port, limit=HEADER_LIMIT)

        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()

            try:
                await self._server.wait_closed()

            except Exception:  # noqa: BLE001 — shutting down; a socket error here is not worth raising
                pass

            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._serve(reader, writer)

        except (ConnectionError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            await self._close(writer)

        except Exception:  # noqa: BLE001 — one bad client must not take the proxy down
            logger.warning('The operations egress proxy dropped a connection', exc_info=True)
            await self._close(writer)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), READ_TIMEOUT)
        line = head.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
        method, _, rest = line.partition(' ')

        if method.upper() != 'CONNECT':
            return await self._refuse(writer, 405, 'Method Not Allowed', 'the operations egress carries only CONNECT')

        target = rest.partition(' ')[0]
        host, _, _ = target.rpartition(':')
        decision = await self._guard.decide(host or target, extract_port(target))

        if not decision.allowed:
            logger.info('Operations egress refused %s: %s', target, decision.reason)

            return await self._refuse(writer, 403, 'Forbidden', decision.reason or 'out of scope')

        try:
            upstream = await asyncio.wait_for(asyncio.open_connection(decision.host, decision.port), DIAL_TIMEOUT)

        except (OSError, asyncio.TimeoutError):
            return await self._refuse(writer, 502, 'Bad Gateway', f'{target} could not be reached')

        writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        await writer.drain()

        await self._relay(reader, writer, *upstream)

    async def _relay(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter, up_r: asyncio.StreamReader, up_w: asyncio.StreamWriter) -> None:
        async def pipe(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
            try:
                while not source.at_eof():
                    chunk = await source.read(65_536)

                    if not chunk:
                        break

                    sink.write(chunk)
                    await sink.drain()

            except (ConnectionError, asyncio.TimeoutError):
                pass

            finally:
                sink.close()

        await asyncio.gather(pipe(client_r, up_w), pipe(up_r, client_w), return_exceptions=True)
        await self._close(client_w)
        await self._close(up_w)

    @staticmethod
    async def _refuse(writer: asyncio.StreamWriter, code: int, status: str, reason: str) -> None:
        body = reason.encode('utf-8', 'replace')
        head = (
            f'HTTP/1.1 {code} {status}\r\n'
            f'Content-Length: {len(body)}\r\n'
            'Content-Type: text/plain; charset=utf-8\r\n'
            'Connection: close\r\n\r\n'
        ).encode('latin-1', 'replace')

        try:
            writer.write(head + body)
            await writer.drain()

        except (ConnectionError, OSError):
            pass

        await EgressProxy._close(writer)

    @staticmethod
    async def _close(writer: asyncio.StreamWriter) -> None:
        if writer.is_closing():
            return

        try:
            writer.close()
            await writer.wait_closed()

        except (ConnectionError, OSError):
            pass
