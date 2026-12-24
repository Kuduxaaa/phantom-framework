"""
Plain proxy path: absolute-form HTTP requests forwarded with aiohttp.

The request target and the response headers are passed on as they came
(`relayed.py`). The response is streamed back to the client; with an interceptor, the
request can be held before it is sent and the response before it is
returned. An upstream TLS verification failure (an `https://` absolute
URL) is answered with 502 and recorded with the failure message.
"""

import asyncio

from typing import Optional
from urllib.parse import urlsplit

import aiohttp

from aiohttp import web, ClientTimeout
from multidict import CIMultiDict

from app.core.proxy.capture import CapturedExchange, header_pairs
from app.core.proxy.errors import bad_gateway, gateway_timeout
from app.core.proxy.framing import reframe_headers
from app.core.upstream_proxy import UpstreamProxyError
from app.core.proxy.handler.base import logger, scope_refusal
from app.core.proxy.handler.plain_hold import PlainHoldMixin
from app.core.proxy.handler.relayed import FILLED_IN, RelayedResponse, every_value, written_url
from app.core.proxy.handler.wire import log_headers
from app.core.proxy.headers import strip_hop_by_hop
from app.core.proxy.intercept import BLOCKED, DROPPED, Action, ReleaseReason, RequestMessage
from app.core.proxy.transport import stream_body
from app.core.tls import tls_failure_message
from app.core.wire_url import wire_target


def target_url(request: web.BaseRequest) -> Optional[str]:
    """
    Resolve the upstream URL for a plain (non-CONNECT) proxy request.

    Proxy clients send the absolute form ('GET http://host:port/path').
    The target is taken from the request line as sent: request.url would
    resolve dot segments and carries the listener's own scheme, and
    request.host drops the port for absolute-form targets. Origin-form
    requests, and absolute ones of another scheme (`ws://`), use the Host
    header.

    Args:
        request: Raw aiohttp request.

    Returns:
        Absolute upstream URL, or None without a usable target.
    """

    raw_target = request._message.path

    if raw_target.startswith(('http://', 'https://')):
        return raw_target

    host = request.headers.get('Host')

    if not host:
        return None

    target = raw_target if raw_target.startswith('/') else wire_target(raw_target)

    return f'http://{host}{target}'


class PlainHTTPMixin(PlainHoldMixin):
    """
    Forwarding of absolute-form HTTP requests.
    """

    async def _handle_http(self, request: web.BaseRequest) -> web.StreamResponse:
        """
        Forward a plain HTTP request upstream and stream the response back.

        Args:
            request: Raw aiohttp request.

        Returns:
            Streamed response.
        """

        url = target_url(request)

        if url is None:
            return web.Response(status=400, text='Missing Host header')

        method = request.method
        headers = strip_hop_by_hop(request.headers)
        body = await request.read()
        version = f'HTTP/{request.version.major}.{request.version.minor}'

        exchange = self._new_exchange(method, url, header_pairs(request.headers.items()), version)
        plan = await self._plan(exchange, tunnel=False)

        if plan is not None and plan.requests:
            limit = self._settings.body_limit

            message = RequestMessage(
                method        = method,
                url           = url,
                http_version  = version,
                headers       = list(exchange.request_headers),
                body          = body if len(body) <= limit else body[:limit],
                body_complete = len(body) <= limit,
            )

            decision = await self._hold('request', plan, exchange, message, gone=lambda: request.transport is None or request.transport.is_closing())

            if decision.action is Action.DROP:
                exchange.request.feed(body)

                if decision.reason is ReleaseReason.SCOPE:
                    blocked = exchange.url.partition('?')[0]
                    self._emit(exchange, BLOCKED)

                    return scope_refusal(blocked)

                self._emit(exchange, DROPPED)

                return bad_gateway('Request dropped in intercept')

            if decision.message is not None:
                edited = decision.message
                replacement = edited.body if message.body_complete else None
                original = list(exchange.request_headers)

                method = edited.method.upper()
                url = edited.url
                body = body if replacement is None else replacement

                headers = strip_hop_by_hop(CIMultiDict(edited.headers))
                headers.popall('Content-Length', None)

                self._apply_request(exchange, edited, reframe_headers(edited.headers, original, replacement))

        exchange.request.feed(body)

        if self._verbose:
            log_headers('>>', f'{method} {url}', headers.items())

        timeout = ClientTimeout(
            connect   = self._settings.connect_timeout,
            sock_read = self._settings.read_timeout,
            total     = self._settings.total_timeout,
        )

        host = urlsplit(url).hostname or ''

        try:
            session = self._session_10 if version == 'HTTP/1.0' else self._session

            upstream = await session.request(
                **self._via_http(host),
                method            = method,
                url               = written_url(url),
                headers           = every_value(headers),
                skip_auto_headers = FILLED_IN,
                data              = body or None,
                timeout           = timeout,
                ssl               = self._upstream_context(host),
                allow_redirects   = False,
            )

        except Exception as error:
            return self._upstream_failed(exchange, method, url, host, error)

        logger.info('%s %s -> %d', method, url, upstream.status)

        if self._verbose:
            log_headers('<<', f'HTTP {upstream.status} {upstream.reason}', upstream.headers.items())

        exchange.status_code = upstream.status
        exchange.response_headers = header_pairs(upstream.headers.items())

        if plan is not None and plan.responses:
            return await self._forward_held_plain_response(request, upstream, exchange, plan)

        response_headers = strip_hop_by_hop(upstream.headers)

        if 'Transfer-Encoding' in upstream.headers:
            response_headers.popall('Content-Length', None)

        response = RelayedResponse(
            status  = upstream.status,
            reason  = upstream.reason,
            headers = response_headers,
        )

        error: Optional[str] = None

        try:
            await response.prepare(request)
            await stream_body(upstream, response, tap=exchange.response.feed)

        except Exception as relay_error:
            error = f'Relay interrupted: {relay_error}'
            response.interrupted()

        finally:
            upstream.close()
            self._emit(exchange, error)

        try:
            await response.write_eof()

        except Exception:
            pass

        return response

    def _upstream_failed(
        self,
        exchange: CapturedExchange,
        method:   str,
        url:      str,
        host:     str,
        error:    Exception,
    ) -> web.Response:
        """
        Record a failed upstream request and build the client's error.

        Args:
            exchange: Exchange being captured.
            method: Method that was sent.
            url: Upstream URL.
            host: Upstream host.
            error: Exception raised by aiohttp.

        Returns:
            504 on timeout, otherwise 502 with the reason.
        """

        if isinstance(error, asyncio.TimeoutError):
            logger.info('%s %s -> 504 (timeout)', method, url)
            self._emit(exchange, 'Upstream timed out')

            return gateway_timeout('Upstream timed out')

        failure = tls_failure_message(error, host)

        if failure is not None:
            logger.info('%s %s -> 502 (TLS verification failed)', method, url)
            self._emit(exchange, failure)

            return bad_gateway(failure)

        if isinstance(error, UpstreamProxyError):
            logger.info('%s %s -> 502 (%s)', method, url, error)
            self._emit(exchange, str(error))

            return bad_gateway(str(error))

        if isinstance(error, aiohttp.ClientConnectorError):
            reason = error.os_error.strerror if error.os_error and error.os_error.strerror else 'connection failed'

            logger.info('%s %s -> 502 (%s)', method, url, reason)
            self._emit(exchange, f'Cannot connect to {error.host}:{error.port}: {reason}')

            return bad_gateway('Cannot connect to upstream')

        logger.debug('Upstream error for %s', url, exc_info=True)
        self._emit(exchange, f'Upstream error: {error}')

        return bad_gateway()
