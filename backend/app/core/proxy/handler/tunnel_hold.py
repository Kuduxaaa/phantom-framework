"""
Intercept holds inside a CONNECT tunnel.

A held request or response has its body read ahead (bounded by the body
limit) before it is held. After the decision the message is sent unchanged
in its original framing, or edited and re-framed with a new Content-Length.
A dropped message is answered with 502 and the tunnel is closed.
"""

import asyncio

from typing import List, Optional, Tuple

from app.core.proxy.capture import CapturedExchange, Headers
from app.core.proxy.framing import (
    allows_body,
    encode_head,
    error_response,
    header_has,
    origin_form,
    reframe_headers,
    request_framing,
    response_framing,
    strip_header,
)
from app.core.proxy.handler.bodies import buffer_body, send_body
from app.core.proxy.handler.capture_hooks import CaptureMixin
from app.core.proxy.handler.base import SCOPE_REFUSAL
from app.core.proxy.intercept import BLOCKED, DROPPED, Action, InterceptPlan, ReleaseReason, RequestMessage, ResponseMessage
from app.core.proxy.upstream import UpstreamConnection


class TunnelHoldMixin(CaptureMixin):
    """
    Holding tunnelled requests and responses.
    """

    @staticmethod
    async def _refuse_by_scope(client_writer: asyncio.StreamWriter, url: str) -> None:
        """
        Answer a request strict scope refuses inside a tunnel; nothing is
        sent upstream or recorded, and the connection ends.
        """

        body = SCOPE_REFUSAL.format(what=url.partition('?')[0]).encode('utf-8')
        head = f'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\nX-Phantom-Blocked: scope\r\nConnection: close\r\n\r\n'

        client_writer.write(head.encode('ascii') + body)
        await client_writer.drain()

    async def _forward_held_request(
        self,
        client_reader:    asyncio.StreamReader,
        client_writer:    asyncio.StreamWriter,
        upstream:         UpstreamConnection,
        request_line:     bytes,
        headers_raw:      List[bytes],
        exchange:         CapturedExchange,
        plan:             InterceptPlan,
        expects_continue: bool,
    ) -> Optional[Tuple[str, Headers]]:
        """
        Hold a tunnelled request, then send it (edited or not) upstream.

        A request announcing `Expect: 100-continue` is answered with
        `100 Continue` by the proxy so its body can be held too; the Expect
        header is then not sent upstream. A dropped request is answered
        with 502 and the tunnel is closed.

        Args:
            client_reader: Decrypted stream from the client.
            client_writer: Encrypted-to-client writer.
            upstream: Connection to the real server.
            request_line: Raw request line.
            headers_raw: Raw header lines, parallel to the parsed headers.
            exchange: Exchange being captured.
            plan: Plan of the exchange.
            expects_continue: The client waits for 100 before its body.

        Returns:
            Method and headers that were sent, or None when dropped.
        """

        headers = list(exchange.request_headers)

        if expects_continue:
            client_writer.write(b'HTTP/1.1 100 Continue\r\n\r\n')
            await client_writer.drain()

            headers_raw = [raw for raw, (name, _) in zip(headers_raw, headers) if name.lower() != 'expect']
            headers = strip_header(headers, 'expect')
            exchange.request_headers = headers

        buffered = await buffer_body(client_reader, headers, request_framing(headers), self._settings.body_limit)

        message = RequestMessage(
            method        = exchange.method,
            url           = exchange.url,
            http_version  = exchange.http_version,
            headers       = list(headers),
            body          = buffered.data,
            body_complete = buffered.complete,
        )

        decision = await self._hold('request', plan, exchange, message, gone=client_writer.is_closing)

        if decision.action is Action.DROP:
            exchange.request.feed(buffered.data)

            if decision.reason is ReleaseReason.SCOPE:
                blocked = exchange.url
                self._emit(exchange, BLOCKED)
                await self._refuse_by_scope(client_writer, blocked)

                return None

            self._emit(exchange, DROPPED)

            client_writer.write(error_response('Request dropped in intercept'))
            await client_writer.drain()

            return None

        await upstream.ensure_open()

        if decision.message is None:
            upstream.writer.write(request_line)
            upstream.writer.writelines(headers_raw)
            upstream.writer.write(b'\r\n')

            await send_body(client_reader, upstream.writer, buffered, None, exchange.request.feed)
            await upstream.writer.drain()

            return message.method, headers

        edited = decision.message
        replacement = edited.body if buffered.complete else None
        sent_headers = reframe_headers(edited.headers, headers, replacement)
        version = edited.http_version or 'HTTP/1.1'

        self._apply_request(exchange, edited, sent_headers)

        upstream.writer.write(encode_head(f'{exchange.method} {origin_form(edited.url)} {version}', sent_headers))

        await send_body(client_reader, upstream.writer, buffered, replacement, exchange.request.feed)
        await upstream.writer.drain()

        return exchange.method, sent_headers

    async def _forward_held_response(
        self,
        upstream:        UpstreamConnection,
        client_writer:   asyncio.StreamWriter,
        status_line:     bytes,
        headers_raw:     List[bytes],
        method:          str,
        request_headers: Headers,
        exchange:        CapturedExchange,
        plan:            InterceptPlan,
        has_body:        bool,
    ) -> bool:
        """
        Hold a tunnelled response, then return it (edited or not).

        A dropped response is replaced by a 502 and the tunnel is closed.
        When the edited status forbids a body (204, 304), the body is not
        sent; the connection is then closed unless the upstream body was
        read completely.

        Args:
            upstream: Connection to the real server.
            client_writer: Encrypted-to-client writer.
            status_line: Raw status line.
            headers_raw: Raw response header lines.
            method: Method of the request that was sent.
            request_headers: Headers of the request that was sent.
            exchange: Exchange being captured.
            plan: Plan of the exchange.
            has_body: Whether the upstream response carries a body.

        Returns:
            True if the connection can carry another exchange.
        """

        headers = list(exchange.response_headers)
        framing = response_framing(headers, has_body)
        buffered = await buffer_body(upstream.reader, headers, framing, self._settings.body_limit)
        start = status_line.decode('latin-1').strip().split(' ', 2)

        message = ResponseMessage(
            status_code   = exchange.status_code or 0,
            reason        = start[2] if len(start) > 2 else '',
            http_version  = start[0] or None,
            headers       = headers,
            body          = buffered.data,
            body_complete = buffered.complete,
        )

        decision = await self._hold('response', plan, exchange, self._request_message(exchange), message, gone=client_writer.is_closing)

        if decision.action is Action.DROP:
            exchange.response.feed(buffered.data)
            self._emit(exchange, DROPPED)

            client_writer.write(error_response('Response dropped in intercept'))
            await client_writer.drain()

            return False

        sends_body = has_body
        replacement: Optional[bytes] = None
        sent_headers = headers

        if decision.message is None:
            client_writer.write(status_line)
            client_writer.writelines(headers_raw)
            client_writer.write(b'\r\n')

        else:
            edited = decision.message
            sends_body = allows_body(edited.status_code, method)
            sent_headers = list(edited.headers)

            if sends_body:
                replacement = edited.body if buffered.complete else None
                sent_headers = reframe_headers(edited.headers, headers, replacement)

            exchange.status_code = edited.status_code
            exchange.response_headers = sent_headers

            start_line = f'{edited.http_version or "HTTP/1.1"} {edited.status_code} {edited.reason}'.rstrip()
            client_writer.write(encode_head(start_line, sent_headers))

        keep_open = not (
            header_has(sent_headers, 'connection', 'close')
            or header_has(request_headers, 'connection', 'close')
        )

        if sends_body:
            keep_open = await send_body(
                upstream.reader,
                client_writer,
                buffered,
                replacement,
                exchange.response.feed,
            ) and keep_open

        elif has_body and not (buffered.complete and buffered.framing in ('chunked', 'length')):
            keep_open = False

        await client_writer.drain()
        self._emit(exchange)

        return keep_open
