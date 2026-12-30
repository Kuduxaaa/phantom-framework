"""
Relay of HTTP/2 inside a CONNECT tunnel (`docs/guides/proxy/protocols.md`,
"HTTP/2").

Used when both the client and the server chose `h2` by ALPN. Each stream
the client opens becomes one captured exchange and one stream on the
server connection, relayed by its own task, so a slow or held request
does not hold up the others. The request is read whole before it is
sent (intercept and match and replace may change it); the response is
streamed to the client as it arrives, frame by frame, unless responses
are held, in which case it is read whole, shown and sent as released.
Informational responses (`100`, `103`) and trailers (gRPC status) are
passed on; trailers are not part of the capture. A stream the server
resets is reset towards the client with the same code, and the other way
round.
"""

import asyncio

from typing import Optional, Tuple
from urllib.parse import urlsplit

from h2.errors import ErrorCodes
from h2.exceptions import ProtocolError, StreamClosedError

from app.core.proxy.capture import CapturedExchange, Headers
from app.core.proxy.h2.endpoint import H2Endpoint, RawHeaders, Stream
from app.core.proxy.h2.headers import outgoing, request_head, split, status_head
from app.core.proxy.handler.base import SCOPE_REFUSAL, logger
from app.core.proxy.handler.capture_hooks import CaptureMixin
from app.core.proxy.intercept import BLOCKED, DROPPED, Action, InterceptPlan, ReleaseReason, RequestMessage, ResponseMessage
from app.core.proxy.upstream import UpstreamConnection
from app.core.scope_patterns import netloc


MAX_BODY = 256 * 1024 * 1024

STREAM_ERRORS = (ConnectionError, OSError, StreamClosedError, ProtocolError)


class StreamReset(Exception):
    """
    The peer reset a stream.

    Attributes:
        code: HTTP/2 error code.
    """

    def __init__(self, code: int):
        try:
            name = ErrorCodes(code).name

        except ValueError:
            name = str(code)

        super().__init__(name)
        self.code = code


class H2TunnelMixin(CaptureMixin):
    """
    HTTP/2 stream-by-stream relay of a MITM tunnel.
    """

    async def _relay_h2(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream:      UpstreamConnection,
    ) -> None:
        """
        Relay streams until either connection closes.
        """

        client = H2Endpoint(client_reader, client_writer, client_side=False)
        server = H2Endpoint(upstream.reader, upstream.writer, client_side=True)
        tasks = set()

        try:
            await client.start()
            await server.start()

            while True:
                waiting = asyncio.ensure_future(client.incoming.get())
                gone = asyncio.ensure_future(server.closed.wait())
                done, _pending = await asyncio.wait({waiting, gone}, return_when=asyncio.FIRST_COMPLETED)

                if waiting not in done:
                    waiting.cancel()
                    break

                gone.cancel()
                stream = waiting.result()

                if stream is None:
                    break

                task = asyncio.ensure_future(self._h2_stream(client, server, stream, upstream))
                tasks.add(task)
                task.add_done_callback(tasks.discard)

            if tasks:
                await asyncio.wait(set(tasks), timeout=self._settings.read_timeout)

        except STREAM_ERRORS:
            pass

        finally:
            for task in list(tasks):
                task.cancel()

            await asyncio.gather(*tasks, return_exceptions=True)
            await server.close()
            await client.close()
            upstream.close()

    async def _h2_stream(self, client: H2Endpoint, server: H2Endpoint, stream: Stream, upstream: UpstreamConnection) -> None:
        """
        Relay one client stream as one exchange.
        """

        _kind, raw = await stream.events.get()
        pseudo, headers = split(raw)
        method = pseudo.get(':method', 'GET').upper()
        path = pseudo.get(':path', '/')
        place = netloc('https', upstream.host, upstream.port)
        authority = pseudo.get(':authority') or place

        if method == 'CONNECT':
            await client.reset(stream, ErrorCodes.REFUSED_STREAM)

            return

        exchange = self._new_exchange(method, f'https://{place}{path}', headers, 'HTTP/2')
        upstream_stream: Optional[Stream] = None

        if await self._refused_by_scope(upstream.host, upstream.port, exchange.url):
            exchange.release()
            await self._h2_answer(client, stream.id, SCOPE_REFUSAL.format(what=exchange.url.partition('?')[0]), status=403)
            await client.reset(stream, ErrorCodes.NO_ERROR)

            return

        try:
            body, trailers = await self._h2_read(client, stream, MAX_BODY)
            plan = await self._plan(exchange, tunnel=True)
            sent = await self._h2_request(client, stream, exchange, plan, method, authority, path, headers, body)

            if sent is None:
                return

            method, authority, path, headers, body, changed = sent
            exchange.request.feed(body)

            upstream_stream = await server.open_request(request_head(method, authority, path) + outgoing(headers, body, changed), end=not body and not trailers)

            if body:
                await server.send_data(upstream_stream.id, body, end=not trailers)

            if trailers:
                await server.send_headers(upstream_stream.id, outgoing(trailers), end=True)

            logger.info('%s %s (h2 via %s)', method, path, upstream.host)

            await self._h2_response(client, server, stream, upstream_stream, exchange, plan)

        except StreamReset as reset:
            self._emit(exchange, f'The {"server" if upstream_stream is not None else "client"} reset the HTTP/2 stream: {reset}')
            await client.reset(stream, reset.code)

            if upstream_stream is not None:
                await server.reset(upstream_stream, reset.code)

        except STREAM_ERRORS as error:
            self._emit(exchange, f'HTTP/2 stream failed: {error}')
            await client.reset(stream, ErrorCodes.INTERNAL_ERROR)

            if upstream_stream is not None:
                await server.reset(upstream_stream)

        except asyncio.CancelledError as error:
            self._fail(exchange, error)
            await client.reset(stream)

            if upstream_stream is not None:
                await server.reset(upstream_stream)

            raise

    async def _h2_read(self, endpoint: H2Endpoint, stream: Stream, limit: int) -> Tuple[bytes, Optional[Headers]]:
        """
        Read a whole body and its trailers, acknowledging the data.

        Raises:
            StreamReset: The peer reset the stream.
            ConnectionError: The body is larger than the limit.
        """

        parts = []
        size = 0
        trailers: Optional[Headers] = None

        while True:
            kind, value = await stream.events.get()

            if kind == 'data':
                data, flow = value
                parts.append(data)
                size += len(data)
                await endpoint.acknowledge(stream, flow)

                if size > limit:
                    raise ConnectionError('the body is larger than the proxy accepts')

            elif kind == 'trailers':
                trailers = split(value)[1]

            elif kind == 'end':
                return b''.join(parts), trailers

            elif kind == 'reset':
                raise StreamReset(int(value))

    async def _h2_request(
        self,
        client:    H2Endpoint,
        stream:    Stream,
        exchange:  CapturedExchange,
        plan:      Optional[InterceptPlan],
        method:    str,
        authority: str,
        path:      str,
        headers:   Headers,
        body:      bytes,
    ) -> Optional[Tuple[str, str, str, Headers, bytes, bool]]:
        """
        Hold the request when the plan says so.

        Returns:
            (method, authority, path, headers, body, body changed) to
            send, or None when it was dropped (the client got a 502).
        """

        if plan is None or not plan.requests:
            return method, authority, path, headers, body, False

        message = RequestMessage(method=method, url=exchange.url, http_version='HTTP/2', headers=list(headers), body=body, body_complete=True)
        decision = await self._hold('request', plan, exchange, message, gone=client.closed.is_set)

        if decision.action is Action.DROP:
            exchange.request.feed(body)

            if decision.reason is ReleaseReason.SCOPE:
                blocked = exchange.url.partition('?')[0]
                self._emit(exchange, BLOCKED)
                await self._h2_answer(client, stream.id, SCOPE_REFUSAL.format(what=blocked), status=403)

                return None

            self._emit(exchange, DROPPED)
            await self._h2_answer(client, stream.id, 'Request dropped in intercept')

            return None

        if decision.message is None:
            return method, authority, path, headers, body, False

        edited = decision.message
        parts = urlsplit(edited.url)
        target = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
        sent = list(edited.headers)

        self._apply_request(exchange, edited, sent)

        return edited.method.upper(), parts.netloc or authority, target, sent, edited.body, edited.body != body

    async def _h2_response(
        self,
        client:    H2Endpoint,
        server:    H2Endpoint,
        stream:    Stream,
        upstream:  Stream,
        exchange:  CapturedExchange,
        plan:      Optional[InterceptPlan],
    ) -> None:
        """
        Pass the response on: streamed, or read whole and held.
        """

        while True:
            kind, value = await upstream.events.get()

            if kind == 'info':
                await client.send_headers(stream.id, list(value))
                continue

            if kind == 'reset':
                raise StreamReset(int(value))

            if kind == 'headers':
                break

        pseudo, headers = split(value)
        status = int(pseudo.get(':status', '0') or 0)
        exchange.status_code = status or None
        exchange.response_headers = headers

        if plan is not None and plan.responses:
            await self._h2_held_response(client, server, stream, upstream, exchange, plan, status, headers)

            return

        await client.send_headers(stream.id, status_head(status) + outgoing(headers))

        while True:
            kind, value = await upstream.events.get()

            if kind == 'data':
                data, flow = value
                exchange.response.feed(data)
                await client.send_data(stream.id, data)
                await server.acknowledge(upstream, flow)

            elif kind == 'trailers':
                await client.send_headers(stream.id, outgoing(split(value)[1]), end=True)
                break

            elif kind == 'end':
                await client.end_stream(stream.id)
                break

            elif kind == 'reset':
                raise StreamReset(int(value))

        server.streams.pop(upstream.id, None)
        client.streams.pop(stream.id, None)
        self._emit(exchange)

    async def _h2_held_response(
        self,
        client:   H2Endpoint,
        server:   H2Endpoint,
        stream:   Stream,
        upstream: Stream,
        exchange: CapturedExchange,
        plan:     InterceptPlan,
        status:   int,
        headers:  Headers,
    ) -> None:
        """
        Read the whole response, hold it, and send it as released.
        """

        body, trailers = await self._h2_read(server, upstream, MAX_BODY)
        message = ResponseMessage(status_code=status, reason='', http_version='HTTP/2', headers=list(headers), body=body, body_complete=True)
        decision = await self._hold('response', plan, exchange, self._request_message(exchange), message, gone=client.closed.is_set)

        if decision.action is Action.DROP:
            exchange.response.feed(body)
            self._emit(exchange, DROPPED)
            await self._h2_answer(client, stream.id, 'Response dropped in intercept')

            return

        changed = False

        if decision.message is not None:
            edited = decision.message
            changed = edited.body != body
            status, headers, body = edited.status_code, list(edited.headers), edited.body
            exchange.status_code = status
            exchange.response_headers = headers

        exchange.response.feed(body)

        await client.send_headers(stream.id, status_head(status) + outgoing(headers, body, changed), end=not body and not trailers)

        if body:
            await client.send_data(stream.id, body, end=not trailers)

        if trailers:
            await client.send_headers(stream.id, outgoing(trailers), end=True)

        server.streams.pop(upstream.id, None)
        client.streams.pop(stream.id, None)
        self._emit(exchange)

    async def _h2_answer(self, client: H2Endpoint, stream_id: int, text: str, status: int = 502) -> None:
        """
        Answer a stream shortly from the proxy itself.
        """

        body = text.encode('utf-8')
        head: RawHeaders = status_head(status) + [(b'content-type', b'text/plain; charset=utf-8'), (b'content-length', str(len(body)).encode('ascii'))]

        try:
            await client.send_headers(stream_id, head)
            await client.send_data(stream_id, body, end=True)

        except STREAM_ERRORS:
            pass
