"""
Proxy runtime.

Owns the embedded intercepting proxy: starts and stops it and decides which
vault captured traffic belongs to. Captured exchanges arrive through
`submit` (the FlowSink contract) and are persisted by the `FlowWriter`
(`app.runtime.flow_writer`); WebSocket handshakes arrive through
`open_websocket` and their frames are persisted by the `WsWriter`
(`app.runtime.ws_writer`). Status changes are broadcast as `proxy.status`.

The listener address can be changed at runtime and is persisted under the
`proxy.listen` setting (`app.runtime.proxy_listen`), which overrides
PROXY_HOST/PROXY_PORT. Binding to all interfaces or a LAN address exposes
the MITM proxy to the network.

Upstream certificates are verified under the policy held by `tls`
(`app.runtime.upstream_tls`), read for every new upstream connection.

What is recorded, and how many body bytes are kept, follows the capture
settings held by `capture` (`app.runtime.capture`); stored history is
pruned on a schedule by `retention` (`app.runtime.retention`).

Interception is a separate switch owned by `InterceptRuntime`
(`app.runtime.intercept`): the proxy can run with it off. Messages still
held when the listener stops or moves are forwarded unchanged first.
"""

import asyncio

from dataclasses import replace
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.browser.launch import free_port
from app.core.events import EventBus
from app.core.exceptions import NotFoundError, ServiceUnavailableError
from app.core.proxy.capture import CapturedExchange
from app.core.proxy.certs import CertManager
from app.core.proxy.config import ProxySettings
from app.core.proxy.constants import HOLD_TIMEOUT
from app.core.proxy.intercept import ReleaseReason
from app.core.proxy.interfaces import local_address_for
from app.core.proxy.server import ProxyServer
from app.core.websocket import WsSessionCapture
from app.models import Vault
from app.runtime.capture import CaptureRuntime
from app.runtime.flow_writer import FlowWriter
from app.runtime.intercept import InterceptRuntime
from app.runtime.proxy_listen import ListenerMixin
from app.runtime.retention import RetentionRuntime
from app.runtime.side_listener import SideListener
from app.runtime.proxy_protocols import ProxyProtocolsRuntime
from app.runtime.upstream_tls import UpstreamTLSRuntime
from app.runtime.upstream_proxy import UpstreamProxyRuntime
from app.config import Settings
from app.core.upstream_proxy import UpstreamProxy
from app.runtime.ws_writer import WsWriter
from app.schemas.proxy import ProxyStatus


class ProxyRuntime(ListenerMixin):
    """
    Lifecycle and capture pipeline of the embedded proxy.
    """

    def __init__(
        self,
        session_factory:   async_sessionmaker[AsyncSession],
        bus:               EventBus,
        settings:          ProxySettings,
        ca_dir:            str,
        advertise_host:    Optional[str] = None,
        advertise_port:    Optional[int] = None,
        intercept_timeout: float = HOLD_TIMEOUT,
        ca_cert_url:       str = '/api/v1/proxy/ca.pem',
        require_auth:      bool = False,
        app_settings:      Optional[Settings] = None,
    ):
        self._session_factory = session_factory
        self._bus = bus
        self._settings = settings
        self._ca_dir = ca_dir
        self._advertise_host = advertise_host
        self._advertise_port = advertise_port
        self._ca_cert_url = ca_cert_url
        self._require_auth = require_auth

        self._certs: Optional[CertManager] = None
        self._server: Optional[ProxyServer] = None
        self._vault_id: Optional[int] = None
        self._error: Optional[str] = None

        self._lock = asyncio.Lock()

        self.capture = CaptureRuntime(session_factory, bus, settings)
        self.retention = RetentionRuntime(session_factory, bus)
        self.tls = UpstreamTLSRuntime(session_factory, bus)
        self.protocols = ProxyProtocolsRuntime(session_factory, settings)
        self.upstream = UpstreamProxyRuntime(session_factory, bus, app_settings) if app_settings is not None else None

        self._writer = FlowWriter(session_factory, bus, self.capture)
        self._ws = WsWriter(session_factory, bus, self.capture)

        self.intercept = InterceptRuntime(
            session_factory = session_factory,
            bus             = bus,
            vault_id        = lambda: self._vault_id,
            timeout         = intercept_timeout,
        )

        self.intercept.on_change = self._announce

    def upstream_proxy(self) -> Optional[UpstreamProxy]:
        """
        The upstream proxy research traffic goes through, or None.
        """

        return self.upstream.current if self.upstream is not None else None

    @property
    def certs(self) -> CertManager:
        """
        Certificate manager, creating the CA on first use.

        Returns:
            CertManager bound to the configured CA directory.
        """

        if self._certs is None:
            self._certs = CertManager(self._ca_dir)

        return self._certs

    @property
    def running(self) -> bool:
        """
        Whether the listener is active.

        Returns:
            True while a server is bound.
        """

        return self._server is not None and self._server.running

    @property
    def configurable(self) -> bool:
        """
        Whether the listener address may be changed.

        Returns:
            False when PROXY_ADVERTISE_HOST is set: the deployment (Docker)
            fixes the bind address and publishes it through a port map.
        """

        return self._advertise_host is None

    def status(self) -> ProxyStatus:
        """
        Current proxy state.

        Returns:
            ProxyStatus.
        """

        return ProxyStatus(
            running      = self.running,
            host         = self._advertise_host or local_address_for(self._settings.host),
            port         = self._advertise_port or self._settings.port,
            bind_host    = self._settings.host,
            bind_port    = self._settings.port,
            vault_id     = self._vault_id,
            ca_cert_url  = self._ca_cert_url,
            error        = self._error,
            intercepting = self.intercept.enabled,
            held         = len(self.intercept.queue),
            skipped      = sum(self.capture.skipped().values()),
            session_label = self.capture.session_label,
        )

    async def set_session_label(self, label: Optional[str]) -> ProxyStatus:
        """
        Label traffic captured from now on (an account or role, such as
        "admin" or "guest"); None or blank stops labelling. Kept in memory
        only: a restart starts unlabelled, so traffic is never labelled
        with a sign-in that may no longer hold.
        """

        self.capture.session_label = (label or '').strip() or None
        await self._announce()

        return self.status()

    async def open(self) -> None:
        """
        Load the saved listener address, intercept options, upstream TLS
        policy, capture settings and retention policy, and start the
        background flow writer and retention task.
        """

        await self._load_listen_setting()
        await self.intercept.load()
        await self.tls.load()
        await self.protocols.load()

        if self.upstream is not None:
            await self.upstream.load()
        await self.capture.load()
        await self.retention.load()

        self._writer.start()
        self._ws.start()
        self.retention.start()

    async def close(self) -> None:
        """
        Stop the proxy, flush pending flows and stop the writer and the
        retention task.
        """

        await self.stop()
        await self._writer.close()
        await self._ws.close()
        await self.retention.close()

    async def start(self, vault_id: int) -> ProxyStatus:
        """
        Start capturing traffic into a vault.

        Args:
            vault_id: Vault receiving captured flows.

        Returns:
            New status.

        Raises:
            NotFoundError: If the vault does not exist.
            ServiceUnavailableError: If the listener cannot bind.
        """

        await self._ensure_vault(vault_id)

        async with self._lock:
            return await self._start_locked(vault_id)

    async def _start_locked(self, vault_id: int) -> ProxyStatus:
        """
        Start the listener; caller holds the lifecycle lock.

        Args:
            vault_id: Vault receiving captured flows.

        Returns:
            New status.
        """

        self._vault_id = vault_id

        if not self.running:
            try:
                await self._bind_locked()

            except ServiceUnavailableError:
                await self._announce()

                raise

        await self._announce()

        return self.status()

    async def _bind_locked(self) -> None:
        """
        Bind a new listener on the current settings; caller holds the lock.

        Raises:
            ServiceUnavailableError: If the address cannot be bound.
        """

        server = ProxyServer(
            self._settings,
            certs       = self.certs,
            sink        = self,
            interceptor = self.intercept,
            tls         = lambda: self.tls.policy,
            upstream    = self.upstream_proxy,
        )

        try:
            await server.start()

        except OSError as error:
            self._error = f'Cannot listen on {self._settings.host}:{self._settings.port}: {error.strerror or error}'

            raise ServiceUnavailableError(self._error) from error

        self._server = server
        self._error = None

    async def stop(self) -> ProxyStatus:
        """
        Stop the listener; captured history is kept.

        Held messages are forwarded unchanged before the listener closes.

        Returns:
            New status.
        """

        async with self._lock:
            if self._server is not None:
                await self.intercept.release(ReleaseReason.STOPPED)
                await self._server.stop()
                self._server = None

                await self._announce()

        return self.status()

    async def set_vault(self, vault_id: int) -> ProxyStatus:
        """
        Route future captured traffic to another vault.

        Args:
            vault_id: Target vault.

        Returns:
            New status.
        """

        await self._ensure_vault(vault_id)
        self._vault_id = vault_id

        await self._announce()

        return self.status()

    def submit(self, exchange: CapturedExchange) -> None:
        """
        FlowSink contract: enqueue a finished exchange without blocking.

        Args:
            exchange: Captured exchange.
        """

        if self._vault_id is None:
            exchange.release()

            return

        self._writer.submit(self._vault_id, exchange)

    def open_websocket(
        self,
        exchange:   CapturedExchange,
        extensions: Optional[str],
        protocol:   Optional[str],
    ) -> Optional[WsSessionCapture]:
        """
        WebSocketSink contract: record a handshake and start its session.

        Args:
            exchange: The finished upgrade exchange.
            extensions: Negotiated extensions.
            protocol: Negotiated subprotocol.

        Returns:
            Session capture to feed, or None without a capture vault.
        """

        if self._vault_id is None:
            exchange.release()

            return None

        handle = self._ws.open(self._vault_id, extensions, protocol)
        self._writer.submit(self._vault_id, exchange, handle)

        return handle.capture

    async def open_side(self, vault_id: int, label: Optional[str], record: bool = True) -> SideListener:
        """
        Open a loopback listener of its own whose traffic belongs to one
        browser session: it lands in `vault_id` under `label`, whatever
        the main listener captures. With `record` off nothing is kept.
        """

        settings = replace(self._settings, host='127.0.0.1', port=free_port(), credential=None)
        side = SideListener(self, vault_id, label, settings.port)
        side.server = ProxyServer(
            settings,
            certs       = self.certs,
            sink        = side if record else None,
            interceptor = self.intercept if record and self._vault_id == vault_id else None,
            tls         = lambda: self.tls.policy,
            upstream    = self.upstream_proxy,
        )
        await side.server.start()

        return side

    async def _ensure_vault(self, vault_id: int) -> None:
        """
        Verify that a vault exists.

        Args:
            vault_id: Vault primary key.

        Raises:
            NotFoundError: If it does not exist.
        """

        async with self._session_factory() as session:
            if await session.get(Vault, vault_id) is None:
                raise NotFoundError('Workspace', vault_id)

    async def _announce(self) -> None:
        """
        Broadcast the proxy status.
        """

        await self._bus.emit('proxy.status', self.status().model_dump(mode='json'))
