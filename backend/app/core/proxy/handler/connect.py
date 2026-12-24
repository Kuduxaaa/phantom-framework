"""
CONNECT handling: man-in-the-middle TLS towards the client.

The upstream TLS connection is opened first, under the upstream TLS policy.
When it fails certificate verification, the client's tunnel is still
established (with Phantom's certificate) so the browser receives a readable
502 explaining the failure, and the request is recorded with the failure
message as its error; nothing is sent upstream. Any other connect failure
is answered with 502 on the CONNECT itself.

With HTTP/2 on, the upstream connection offers `h2` as well, and the
client is offered `h2` only when the server chose it. When both choose
it the tunnel is relayed stream by stream (`h2_tunnel`); when the client
keeps to HTTP/1.1 the upstream connection is opened again for HTTP/1.1.
"""

import asyncio

from typing import Optional, Tuple

from aiohttp import web

from app.core.proxy.errors import bad_gateway
from app.core.proxy.framing import error_response, header_has, request_framing
from app.core.proxy.handler.base import logger
from app.core.proxy.handler.bodies import buffer_body
from app.core.proxy.handler.capture_hooks import CaptureMixin
from app.core.proxy.handler.wire import read_headers, split_request_line
from app.core.proxy.upstream import UpstreamConnection
from app.core.scope_patterns import netloc
from app.core.tls import tls_failure_message


TUNNEL_ERRORS = (
    ConnectionError,
    OSError,
    ValueError,
    asyncio.IncompleteReadError,
    asyncio.LimitOverrunError,
    asyncio.CancelledError,
)


def parse_connect_target(request: web.BaseRequest) -> Tuple[str, int]:
    """
    Parse the authority of a CONNECT request.

    Args:
        request: CONNECT request.

    Returns:
        Host and port (443 when omitted).
    """

    target = request._message.path or request.host or ''
    host, _, port = target.rpartition(':')

    if not host:
        return target.strip('[]'), 443

    try:
        return host.strip('[]'), int(port)

    except ValueError:
        return target, 443


class ConnectMixin(CaptureMixin):
    """
    CONNECT tunnels with TLS terminated by the proxy.
    """

    async def _handle_connect(self, request: web.BaseRequest) -> web.StreamResponse:
        """
        Terminate TLS for a CONNECT tunnel and relay the decrypted traffic.

        The 200 response is written before the TLS upgrade because the client
        waits for it before sending its ClientHello. `loop.start_tls` wraps the
        existing transport, which works on the Windows proactor loop too.
        The stream protocol is handed to `start_tls` itself: a client may send
        its first request together with the end of the handshake, and those
        bytes must not reach aiohttp's protocol.

        Args:
            request: CONNECT request.

        Returns:
            Empty response once the tunnel closes.
        """

        host, port = parse_connect_target(request)

        if not host:
            return web.Response(status=400, text='Invalid CONNECT target')

        http2 = bool(getattr(self._settings, 'http2', False))
        upstream = UpstreamConnection(host, port, self._upstream_context(host, http2), self._settings.connect_timeout, via=self._via(host))
        failure = None

        try:
            await upstream.open()

        except (asyncio.TimeoutError, OSError) as error:
            failure = tls_failure_message(error, host)

            if failure is None:
                logger.info('CONNECT %s:%d -> 502 (%s)', host, port, error)

                return bad_gateway(f'Cannot connect to {host}:{port}')

            logger.info('CONNECT %s:%d -> upstream TLS verification failed (%s)', host, port, error)

        transport = request.transport

        if transport is None:
            upstream.close()

            return bad_gateway('Client transport unavailable')

        transport.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        await asyncio.sleep(0)

        server_h2 = failure is None and upstream.alpn == 'h2'
        mitm_ctx = self._certs.get_context(host, http2=server_h2)
        loop = asyncio.get_running_loop()

        client_reader = asyncio.StreamReader()
        client_protocol = asyncio.StreamReaderProtocol(client_reader)

        try:
            tls_transport = await loop.start_tls(
                transport,
                client_protocol,
                mitm_ctx,
                server_side           = True,
                ssl_handshake_timeout = 10.0,
            )

        except Exception as error:
            logger.info('CONNECT %s:%d -> TLS handshake failed (%s)', host, port, error)
            transport.close()
            upstream.close()

            return web.Response()

        client_protocol.connection_made(tls_transport)

        client_writer = asyncio.StreamWriter(tls_transport, client_protocol, client_reader, loop)

        if failure is not None:
            await self._refuse_tunnel(client_reader, client_writer, host, port, failure)

            return web.Response()

        client_tls = tls_transport.get_extra_info('ssl_object')
        client_h2 = client_tls is not None and client_tls.selected_alpn_protocol() == 'h2'

        if server_h2 and client_h2:
            logger.info('CONNECT %s:%d -> MITM tunnel established (HTTP/2)', host, port)
            await self._relay_h2(client_reader, client_writer, upstream)

            return web.Response()

        if server_h2:
            upstream = await self._reopen_http1(upstream)

            if upstream is None:
                client_writer.close()

                return web.Response()

        logger.info('CONNECT %s:%d -> MITM tunnel established', host, port)

        await self._relay_tls(client_reader, client_writer, upstream)

        return web.Response()

    async def _reopen_http1(self, upstream: UpstreamConnection) -> Optional[UpstreamConnection]:
        """
        The upstream connection again, asking for HTTP/1.1 only, for a
        client that did not choose HTTP/2 although the server did.

        Returns:
            The new connection, or None when it could not be opened.
        """

        upstream.close()
        again = UpstreamConnection(upstream.host, upstream.port, self._upstream_context(upstream.host), self._settings.connect_timeout, via=self._via(upstream.host))

        try:
            await again.open()

        except (asyncio.TimeoutError, OSError) as error:
            logger.info('CONNECT %s:%d -> reopening for HTTP/1.1 failed (%s)', upstream.host, upstream.port, error)

            return None

        return again

    async def _refuse_tunnel(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        host:          str,
        port:          int,
        failure:       str,
    ) -> None:
        """
        Answer the first request of a tunnel whose upstream failed TLS
        verification with a 502, record it, and close the tunnel.

        Args:
            client_reader: Decrypted stream from the client.
            client_writer: Encrypted-to-client writer.
            host: Upstream host.
            port: Upstream port.
            failure: Verification failure message.
        """

        try:
            request_line = await client_reader.readline()

            if not request_line or request_line == b'\r\n':
                return

            _, headers = await read_headers(client_reader)
            method, target, version = split_request_line(request_line)

            exchange = self._new_exchange(method, f'https://{netloc("https", host, port)}{target}', headers, version)

            if not header_has(headers, 'expect', '100-continue'):
                buffered = await buffer_body(client_reader, headers, request_framing(headers), self._settings.body_limit)
                exchange.request.feed(buffered.data)

            self._emit(exchange, failure)

            client_writer.write(error_response(failure))
            await client_writer.drain()

        except TUNNEL_ERRORS:
            pass

        finally:
            try:
                client_writer.close()

            except Exception:
                pass
