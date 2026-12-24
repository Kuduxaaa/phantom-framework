"""
A proxy listener of one browser session
(`docs/guides/research-browser.md`).

The browser sends every session of an account through a loopback port of
its own, so the proxy knows which account sent a request without looking
at cookies, and labels it.
"""

from typing import Any, Optional

from app.core.proxy.capture import CapturedExchange
from app.core.proxy.server import ProxyServer
from app.core.websocket import WsSessionCapture


class SideListener:
    """
    The listener and the sink of its traffic.

    Attributes:
        vault_id: Vault its traffic belongs to.
        label: Session label of its traffic, or None.
        port: Loopback port.
    """

    def __init__(self, proxy: Any, vault_id: int, label: Optional[str], port: int):
        self.proxy = proxy
        self.vault_id = vault_id
        self.label = label
        self.port = port
        self.server: Optional[ProxyServer] = None

    def submit(self, exchange: CapturedExchange) -> None:
        exchange.label = self.label
        self.proxy._writer.submit(self.vault_id, exchange)

    def open_websocket(self, exchange: CapturedExchange, extensions: Optional[str], protocol: Optional[str]) -> Optional[WsSessionCapture]:
        exchange.label = self.label
        handle = self.proxy._ws.open(self.vault_id, extensions, protocol)
        self.proxy._writer.submit(self.vault_id, exchange, handle)

        return handle.capture

    async def close(self) -> None:
        if self.server is not None:
            await self.server.stop()
            self.server = None
