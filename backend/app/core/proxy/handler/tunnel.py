"""
Relay of decrypted HTTP/1.x exchanges inside a CONNECT tunnel.

Requests and responses are parsed just enough to frame them (chunked,
Content-Length or connection close), so each exchange can be captured,
held in intercept and the connection kept alive. The answer is read while
the request body may still be on its way. 1xx responses are passed
through; after `101 Switching Protocols` bytes are piped untouched, and a
WebSocket session is read frame by frame from a copy (`ws_capture`).
"""

import asyncio

from typing import List

from app.core.proxy.capture import CapturedExchange
from app.core.proxy.framing import allows_body, header_has
from app.core.proxy.handler.base import logger
from app.core.proxy.handler.bodies import relay_body, relay_request_body
from app.core.proxy.handler.connect import TUNNEL_ERRORS
from app.core.proxy.handler.tunnel_hold import TunnelHoldMixin
from app.core.proxy.handler.upload import Send, Upload
from app.core.proxy.handler.wire import log_headers, read_headers, split_request_line, status_code
from app.core.proxy.handler.ws_capture import WsCaptureMixin
from app.core.proxy.upstream import UpstreamConnection
from app.core.scope_patterns import netloc


class TunnelMixin(TunnelHoldMixin, WsCaptureMixin):
    """
    Exchange-by-exchange relay of a MITM tunnel.
    """

    async def _relay_tls(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream:      UpstreamConnection,
    ) -> None:
        """
        Relay decrypted HTTP/1.1 exchanges until either side closes.

        Args:
            client_reader: Decrypted stream from the client.
            client_writer: Encrypted-to-client writer.
            upstream: Connection to the real server.
        """

        try:
            while True:
                keep_open = await self._relay_one(client_reader, client_writer, upstream)

                if not keep_open:
                    break

        except TUNNEL_ERRORS:
            pass

        finally:
            upstream.close()

            try:
                client_writer.close()

            except Exception:
                pass

    async def _relay_one(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream:      UpstreamConnection,
    ) -> bool:
        """
        Relay one request/response exchange inside a TLS tunnel.

        Args:
            client_reader: Decrypted stream from the client.
            client_writer: Encrypted-to-client writer.
            upstream: Connection to the real server.

        Returns:
            True if the connection can carry another exchange.
        """

        request_line = await client_reader.readline()

        if not request_line or request_line == b'\r\n':
            return False

        request_headers_raw, request_headers = await read_headers(client_reader)
        method, target, version = split_request_line(request_line)

        exchange = self._new_exchange(method, f'https://{netloc("https", upstream.host, upstream.port)}{target}', request_headers, version)

        if await self._refused_by_scope(upstream.host, upstream.port, exchange.url):
            exchange.release()
            await self._refuse_by_scope(client_writer, exchange.url)

            return False

        try:
            return await self._exchange(client_reader, client_writer, upstream, request_line, request_headers_raw, exchange)

        except TUNNEL_ERRORS as error:
            self._fail(exchange, error)

            raise

    async def _exchange(
        self,
        client_reader:       asyncio.StreamReader,
        client_writer:       asyncio.StreamWriter,
        upstream:            UpstreamConnection,
        request_line:        bytes,
        request_headers_raw: List[bytes],
        exchange:            CapturedExchange,
    ) -> bool:
        """
        Send the request whose head was read and pass its answer back.

        Args:
            client_reader: Decrypted stream from the client, at the body.
            client_writer: Encrypted-to-client writer.
            upstream: Connection to the real server.
            request_line: Raw request line.
            request_headers_raw: Raw header lines.
            exchange: Exchange being captured.

        Returns:
            True if the connection can carry another exchange.
        """

        method, target, _ = split_request_line(request_line)
        request_headers = exchange.request_headers
        expects_continue = header_has(request_headers, 'expect', '100-continue')
        plan = await self._plan(exchange, tunnel=True)
        send: Send = lambda writer, tap: relay_request_body(client_reader, writer, request_headers, tap)

        if plan is not None and plan.requests:
            sent = await self._forward_held_request(
                client_reader,
                client_writer,
                upstream,
                request_line,
                request_headers_raw,
                exchange,
                plan,
                expects_continue,
            )

            if sent is None:
                return False

            method, request_headers, send = sent
            expects_continue = False

        else:
            await upstream.ensure_open()

            upstream.writer.write(request_line)
            upstream.writer.writelines(request_headers_raw)
            upstream.writer.write(b'\r\n')

            await upstream.writer.drain()

        if self._verbose:
            log_headers('>>', request_line.decode('latin-1').strip(), request_headers)

        upload = Upload(upstream.writer, exchange.request.feed)

        if not expects_continue:
            upload.start(send)

        try:
            while True:
                status_line = await upload.answer_line(upstream.reader)

                if not status_line:
                    self._emit(exchange, 'Upstream closed the connection without a response')

                    return False

                response_headers_raw, response_headers = await read_headers(upstream.reader)
                code = status_code(status_line)

                if not 100 <= code < 200 or code == 101:
                    break

                client_writer.write(status_line)
                client_writer.writelines(response_headers_raw)
                client_writer.write(b'\r\n')

                await client_writer.drain()

                if code == 100 and expects_continue:
                    expects_continue = False
                    upload.start(send)

            exchange.status_code = code or None
            exchange.response_headers = response_headers

            logger.info('%s %s (via %s) -> %s', method, target, upstream.host, status_line.decode('latin-1').strip())

            if self._verbose:
                log_headers('<<', status_line.decode('latin-1').strip(), response_headers)

            has_body = allows_body(code, method)

            if plan is not None and plan.responses and code != 101:
                keep_open = await self._forward_held_response(
                    upstream,
                    client_writer,
                    status_line,
                    response_headers_raw,
                    method,
                    request_headers,
                    exchange,
                    plan,
                    has_body,
                )

                return await upload.settle() and keep_open and not expects_continue

            client_writer.write(status_line)
            client_writer.writelines(response_headers_raw)
            client_writer.write(b'\r\n')

            if code == 101:
                await client_writer.drain()
                await self._relay_upgraded(exchange, client_reader, client_writer, upstream)

                return False

            keep_open = not (
                header_has(response_headers, 'connection', 'close')
                or header_has(request_headers, 'connection', 'close')
                or expects_continue
            )

            if has_body:
                keep_open = await relay_body(upstream.reader, client_writer, response_headers, exchange) and keep_open

            await client_writer.drain()
            self._emit(exchange)

            return await upload.settle() and keep_open

        finally:
            await upload.cancel()
