"""
The scope-bound egress of an operations sandbox
(`docs/design/engagement-sandbox.md`, phase 2): the guard refuses anything the
engagement's scope does not allow, and the proxy carries only CONNECT and only
what the guard allows. The guard is tested on its own with a stand-in resolver;
the proxy is tested over loopback with a stand-in guard, so neither needs
Docker or the network.
"""

import asyncio

from typing import FrozenSet, Optional, Tuple

import pytest

from app.core.scope import ScopePolicy
from app.runtime.ops_egress import Decision, EgressGuard, EgressProxy


def policy(incl, excl=(), **kw) -> ScopePolicy:
    return ScopePolicy.from_rules({'in': list(incl), 'out': list(excl), **kw})


def guard(incl, excl=(), *, resolves=None, own_ports=frozenset(), halted=False) -> EgressGuard:
    table = resolves or {}

    return EgressGuard(
        policy(incl, excl),
        own_ports = own_ports,
        halted    = lambda: halted,
        resolver  = lambda host: frozenset(table.get(host, set())),
    )


def decide(g: EgressGuard, host: str, port: Optional[int]) -> Decision:
    return asyncio.run(g.decide(host, port))


# --- the guard's decision --------------------------------------------------

def test_an_in_scope_host_is_allowed_and_pinned_to_its_resolved_address() -> None:
    d = decide(guard(['*.lab.test'], resolves={'app.lab.test': {'93.184.216.34'}}), 'app.lab.test', 443)

    assert d.allowed and (d.host, d.port) == ('93.184.216.34', 443)   # the pinned address, not the name


def test_an_ip_literal_in_scope_is_dialled_as_is() -> None:
    d = decide(guard(['93.184.216.0/24']), '93.184.216.34', 8080)

    assert d.allowed and d.host == '93.184.216.34'


@pytest.mark.parametrize('host, port, incl, excl', [
    ('evil.com', 443, ['*.lab.test'], []),              # not included
    ('secret.lab.test', 443, ['*.lab.test'], ['secret.lab.test']),   # excluded host
    ('app.lab.test', 22, ['*.lab.test'], ['*.lab.test:22']),         # excluded port
])
def test_a_host_out_of_scope_is_refused(host, port, incl, excl) -> None:
    d = decide(guard(incl, excl, resolves={host: {'93.184.216.34'}}), host, port)

    assert not d.allowed and 'out of scope' in d.reason


def test_an_in_scope_name_resolving_into_an_excluded_network_is_refused() -> None:
    g = guard(['*.lab.test'], ['10.9.9.0/24'], resolves={'app.lab.test': {'10.9.9.9'}})
    d = decide(g, 'app.lab.test', 443)

    assert not d.allowed and 'excluded network' in d.reason           # pinning check catches the resolution


def test_a_name_resolving_to_the_host_itself_is_refused() -> None:
    g = guard(['*.lab.test'], resolves={'app.lab.test': {'127.0.0.1'}})
    d = decide(g, 'app.lab.test', 443)

    assert not d.allowed and 'Phantom runs on' in d.reason            # no pivot to the host


def test_a_name_that_does_not_resolve_is_refused() -> None:
    d = decide(guard(['*.lab.test'], resolves={}), 'app.lab.test', 443)

    assert not d.allowed and 'does not resolve' in d.reason


def test_phantoms_own_port_is_refused() -> None:
    d = decide(guard(['*.lab.test'], own_ports=frozenset({8000}), resolves={'app.lab.test': {'93.184.216.34'}}), 'app.lab.test', 8000)

    assert not d.allowed and "Phantom's own" in d.reason


def test_a_host_scoped_by_url_path_is_refused_a_tunnel_cannot_keep_to_it() -> None:
    g = EgressGuard(ScopePolicy.from_rules({'in': ['app.lab.test'], 'in_urls': ['http://app.lab.test/ok']}),
                    resolver=lambda host: frozenset({'93.184.216.34'}))
    d = asyncio.run(g.decide('app.lab.test', 443))

    assert not d.allowed and 'URL path' in d.reason


def test_nothing_goes_out_while_the_emergency_stop_is_on() -> None:
    d = decide(guard(['*.lab.test'], halted=True, resolves={'app.lab.test': {'93.184.216.34'}}), 'app.lab.test', 443)

    assert not d.allowed and 'emergency stop' in d.reason


@pytest.mark.parametrize('host, port', [('', 443), ('app.lab.test', None), ('app.lab.test', 99999)])
def test_a_missing_host_or_port_is_refused(host, port) -> None:
    assert not decide(guard(['*.lab.test']), host, port).allowed


# --- the proxy's protocol --------------------------------------------------

class StubGuard:
    """A guard that always returns the same decision, so the proxy is tested
    without the scope logic or a real resolution."""

    def __init__(self, decision: Decision):
        self._decision = decision

    async def decide(self, host: str, port: Optional[int]) -> Decision:
        return self._decision


async def echo() -> Tuple[asyncio.AbstractServer, int]:
    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while chunk := await reader.read(1024):
            writer.write(chunk)
            await writer.drain()

        writer.close()

    server = await asyncio.start_server(serve, '127.0.0.1', 0)

    return server, server.sockets[0].getsockname()[1]


async def connect(proxy_port: int, target: str, method: str = 'CONNECT') -> Tuple[str, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection('127.0.0.1', proxy_port)
    writer.write(f'{method} {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)

    return head.split(b'\r\n', 1)[0].decode(), reader, writer


def test_the_proxy_tunnels_an_allowed_connection_and_relays_both_ways() -> None:
    async def scenario() -> None:
        server, upstream = await echo()
        proxy = await EgressProxy(StubGuard(Decision(True, '127.0.0.1', upstream))).start()

        try:
            status, reader, writer = await connect(proxy.port, 'app.lab.test:443')
            assert '200' in status and 'established' in status

            writer.write(b'ping')
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), 5) == b'ping'   # the echo came back through the tunnel

            writer.close()

        finally:
            await proxy.stop()
            server.close()

    asyncio.run(scenario())


def test_the_proxy_refuses_a_connection_the_guard_denies() -> None:
    async def scenario() -> None:
        proxy = await EgressProxy(StubGuard(Decision(False, reason='evil.com is out of scope'))).start()

        try:
            status, reader, _ = await connect(proxy.port, 'evil.com:443')
            body = await asyncio.wait_for(reader.read(200), 5)

            assert '403' in status and b'out of scope' in body

        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_the_proxy_carries_only_connect() -> None:
    async def scenario() -> None:
        proxy = await EgressProxy(StubGuard(Decision(True, '127.0.0.1', 1))).start()

        try:
            status, _, _ = await connect(proxy.port, 'http://app.lab.test/', method='GET')
            assert '405' in status

        finally:
            await proxy.stop()

    asyncio.run(scenario())


def test_an_allowed_but_unreachable_upstream_is_a_bad_gateway() -> None:
    async def scenario() -> None:
        server, closed = await echo()
        server.close()
        await server.wait_closed()                     # a port nothing listens on now

        proxy = await EgressProxy(StubGuard(Decision(True, '127.0.0.1', closed))).start()

        try:
            status, _, _ = await connect(proxy.port, 'app.lab.test:443')
            assert '502' in status

        finally:
            await proxy.stop()

    asyncio.run(scenario())
