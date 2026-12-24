"""
State shared by the parts of the proxy handler.

`ProxyHandler` is assembled from mixins, one per concern (plain HTTP,
CONNECT, tunnel relay, intercept holds inside a tunnel, WebSocket, capture
hooks). They all read the attributes declared here.
"""

import asyncio
import logging
import ssl

from typing import Any, Callable, Dict, Optional

from aiohttp import BasicAuth, ClientSession, web

from app.core.proxy.capture import FlowSink
from app.core.proxy.certs import CertManager
from app.core.proxy.config import ProxySettings
from app.core.proxy.intercept import Interceptor
from app.core.tls import DEFAULT_POLICY, UpstreamTLSPolicy
from app.core.upstream_proxy import UpstreamProxy, UpstreamProxyError


logger = logging.getLogger('ph-proxy.handler')

TLSPolicySource = Callable[[], UpstreamTLSPolicy]

SCOPE_REFUSAL = 'Blocked by Phantom: {what} is outside the scope (strict scope is on). Add it to the scope or turn strict scope off.\n'

UpstreamSource = Callable[[], Optional[UpstreamProxy]]


def scope_refusal(what: str) -> web.Response:
    """
    The answer to a request strict scope refuses; nothing is sent upstream
    or recorded.
    """

    return web.Response(
        status       = 403,
        content_type = 'text/plain',
        text         = SCOPE_REFUSAL.format(what=what),
        headers      = {'X-Phantom-Blocked': 'scope'},
    )


class HandlerBase:
    """
    Configuration and collaborators of a proxy handler.

    Attributes:
        _settings: Listener, timeout and body limit configuration.
        _verbose: Log full headers.
        _certs: CA and per-host certificate manager.
        _sink: Receives finished exchanges, if set.
        _interceptor: Holds messages for review, if set.
        _tls: Returns the current upstream TLS policy.
        _upstream: Returns the upstream proxy for new connections, or None.
        _session: Upstream HTTP session of the plain path.
        _session_10: The same for clients that speak HTTP/1.0.
        _stopping: Set when the proxy stops; ends open WebSocket relays.
    """

    def __init__(
        self,
        settings:    ProxySettings,
        verbose:     bool = False,
        certs:       Optional[CertManager] = None,
        sink:        Optional[FlowSink] = None,
        interceptor: Optional[Interceptor] = None,
        tls:         Optional[TLSPolicySource] = None,
        upstream:    Optional[UpstreamSource] = None,
    ) -> None:
        self._settings = settings
        self._verbose = verbose
        self._certs = certs or CertManager()
        self._sink = sink
        self._interceptor = interceptor
        self._tls: TLSPolicySource = tls or (lambda: DEFAULT_POLICY)
        self._upstream: UpstreamSource = upstream or (lambda: None)
        self._session: Optional[ClientSession] = None
        self._session_10: Optional[ClientSession] = None
        self._stopping = asyncio.Event()

    def _upstream_context(self, host: str, http2: bool = False) -> ssl.SSLContext:
        """
        Client SSL context for an upstream host under the current policy.

        Args:
            host: Upstream host.
            http2: Offer HTTP/2 as well as HTTP/1.1 by ALPN.

        Returns:
            Verifying context, or the insecure one for a host with an
            exception.
        """

        return self._tls().context(host, http2)

    def _via(self, host: str) -> Optional[UpstreamProxy]:
        """
        The upstream proxy a connection to a host goes through, or None
        to connect directly.
        """

        proxy = self._upstream()

        return proxy if proxy is not None and proxy.applies(host) else None

    def _via_http(self, host: str) -> Dict[str, Any]:
        """
        aiohttp request options that send a plain request through the
        upstream proxy: an HTTP proxy is used directly.

        Raises:
            UpstreamProxyError: The upstream proxy is SOCKS, which the
                plain path cannot use.
        """

        proxy = self._via(host)

        if proxy is None:
            return {}

        if proxy.socks:
            raise UpstreamProxyError('Plain http:// requests cannot go through a SOCKS upstream proxy; use https://, or an HTTP upstream proxy')

        auth = BasicAuth(proxy.username, proxy.password or '') if proxy.username else None

        return {'proxy': proxy.url(credentials=False), 'proxy_auth': auth}
