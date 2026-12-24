"""
Forward intercepting proxy handler.

Handles three kinds of client requests:

- absolute-form HTTP requests, forwarded with aiohttp (`plain`);
- CONNECT, answered with a man-in-the-middle TLS tunnel using a certificate
  generated for the requested host (`connect`), then relayed as HTTP/1.1
  (`tunnel`, `tunnel_hold`);
- WebSocket upgrades, relayed in both directions (`websocket`).

Every finished HTTP exchange is handed to an optional FlowSink for capture
(`capture_hooks`); a WebSocket handshake opens a session capture on a sink
that records frames (`ws_capture`, `app.core.proxy.ws_sink`). The handler
has no knowledge of storage or workspace.

With an optional Interceptor, a request can be held before it is sent
upstream and a response before it is returned to the client. Holding reads
the body ahead, up to the body limit; a larger body is held with its first
part only, is not editable and is relayed in its original framing after
the decision. A held exchange suspends only the task relaying its own
connection.

Upstream TLS certificates are checked under the policy returned by `tls`
(verified by default, see `app.core.tls`).

A request aimed at the proxy itself is answered locally and never
forwarded (`own_page`), so it cannot loop back into the proxy. While the
user has chosen an exposed address, other machines must authenticate
(`access`).
"""

import asyncio

from urllib.parse import urlsplit

from aiohttp import web, ClientSession, HttpVersion10, TCPConnector

from app.core.proxy.handler.access import refusal
from app.core.proxy.handler.connect import ConnectMixin, parse_connect_target
from app.core.proxy.handler.h2_tunnel import H2TunnelMixin
from app.core.proxy.handler.own_page import OWN_NAME, is_own_target, own_response, own_url_target
from app.core.proxy.handler.plain import PlainHTTPMixin, target_url
from app.core.proxy.handler.own_tls import OwnTLSMixin
from app.core.proxy.handler.tunnel import TunnelMixin
from app.core.proxy.handler.websocket import WebSocketMixin
from app.core.proxy.transport import is_websocket_upgrade
from app.core.scope import extract_port



def scope_refusal(host: str) -> web.Response:
    """
    The answer to a request strict scope refuses; nothing is sent upstream
    or recorded.
    """

    return web.Response(
        status       = 403,
        content_type = 'text/plain',
        text         = f'Blocked by Phantom: {host} is outside the capture workspace\'s scope (strict scope is on). Add it to the scope or turn strict scope off.\n',
        headers      = {'X-Phantom-Blocked': 'scope'},
    )

class ProxyHandler(PlainHTTPMixin, ConnectMixin, TunnelMixin, H2TunnelMixin, WebSocketMixin, OwnTLSMixin):
    """
    Forward intercepting proxy with MITM TLS support.

    Uses web.Server (raw handler) instead of web.Application routing because
    aiohttp's router strips absolute URIs and cannot handle CONNECT
    authority-form requests.
    """

    async def start(self) -> None:
        """
        Create the upstream HTTP sessions.

        The connector itself does not verify; each request passes the SSL
        context chosen by the upstream TLS policy for its host.
        """

        self._stopping = asyncio.Event()
        connector = TCPConnector(ssl=False, force_close=True)

        self._session = ClientSession(
            connector       = connector,
            auto_decompress = False,
        )

        self._session_10 = ClientSession(
            connector       = connector,
            connector_owner = False,
            auto_decompress = False,
            version         = HttpVersion10,
        )

    def end_websockets(self) -> None:
        """
        End the open WebSocket relays of the plain path with `1001 Going
        Away`, before the listener waits for its handlers to finish.
        """

        self._stopping.set()

    async def stop(self) -> None:
        """
        Close the upstream HTTP sessions.
        """

        for session in (self._session_10, self._session):
            if session:
                await session.close()

    async def handle(self, request: web.BaseRequest) -> web.StreamResponse:
        """
        Dispatch a client request.

        Args:
            request: Raw aiohttp request.

        Returns:
            Response sent to the client.
        """

        refused = refusal(request, self._settings.credential)

        if refused is not None:
            return refused

        if request.method == 'CONNECT':
            host, port = parse_connect_target(request)

            if host.strip('[]').lower() == OWN_NAME and port == 443:
                return await self._serve_own_tls(request)

            if is_own_target(host, port, self._settings):
                return web.Response(status=400, text='Phantom\'s proxy does not tunnel to itself. Open http://phantom/ for the CA certificate.\n')

            if await self._refused_by_scope(host, port):
                return scope_refusal(host)

            return await self._handle_connect(request)

        own = own_url_target(target_url(request), self._settings)

        if own is not None:
            return own_response(own, self._settings, self._certs)

        url = target_url(request) or ''
        target = urlsplit(url).hostname

        if target and await self._refused_by_scope(target, extract_port(url) or 80):
            return scope_refusal(target)

        if is_websocket_upgrade(request):
            return await self._handle_websocket(request)

        return await self._handle_http(request)

    async def _refused_by_scope(self, host: str, port: int) -> bool:
        """
        Whether strict scope refuses this host and port.
        """

        refuses = getattr(self._interceptor, 'refuses', None)

        return bool(refuses is not None and await refuses(host.strip('[]'), port))
