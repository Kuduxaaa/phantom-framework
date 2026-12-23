"""
Intercept hold of a plain-path response.

The upstream body is read ahead up to the body limit, held, then returned
to the client edited or unchanged; a body larger than the limit is held
with its first part and the rest is streamed after the decision.
"""

from typing import Optional

import aiohttp

from aiohttp import web
from multidict import CIMultiDict

from app.core.proxy.capture import CapturedExchange
from app.core.proxy.constants import BUFFER_SIZE
from app.core.proxy.errors import bad_gateway
from app.core.proxy.framing import reframe_headers
from app.core.proxy.handler.capture_hooks import CaptureMixin
from app.core.proxy.handler.relayed import RelayedResponse
from app.core.proxy.headers import strip_hop_by_hop
from app.core.proxy.intercept import DROPPED, Action, InterceptPlan, ResponseMessage
from app.core.proxy.transport import stream_body


class PlainHoldMixin(CaptureMixin):
    """
    Holding plain-path responses.
    """

    async def _forward_held_plain_response(
        self,
        request:  web.BaseRequest,
        upstream: aiohttp.ClientResponse,
        exchange: CapturedExchange,
        plan:     InterceptPlan,
    ) -> web.StreamResponse:
        """
        Hold a plain HTTP response, then return it (edited or not).

        Args:
            request: Client request.
            upstream: Upstream response with unread body.
            exchange: Exchange being captured.
            plan: Plan of the exchange.

        Returns:
            Response sent to the client.
        """

        limit = self._settings.body_limit
        data = bytearray()
        complete = False

        try:
            while len(data) <= limit:
                block = await upstream.content.read(BUFFER_SIZE)

                if not block:
                    complete = True
                    break

                data.extend(block)

        except Exception as read_error:
            upstream.close()
            exchange.response.feed(bytes(data))
            self._emit(exchange, f'Relay interrupted: {read_error}')

            return bad_gateway()

        message = ResponseMessage(
            status_code   = upstream.status,
            reason        = upstream.reason or '',
            http_version  = f'HTTP/{upstream.version.major}.{upstream.version.minor}' if upstream.version else None,
            headers       = list(exchange.response_headers),
            body          = bytes(data),
            body_complete = complete,
        )

        decision = await self._hold('response', plan, exchange, self._request_message(exchange), message, gone=lambda: request.transport is None or request.transport.is_closing())

        if decision.action is Action.DROP:
            upstream.close()
            exchange.response.feed(message.body)
            self._emit(exchange, DROPPED)

            return bad_gateway('Response dropped in intercept')

        sent = decision.message or message
        body = sent.body if complete else message.body

        if decision.message is not None:
            exchange.status_code = sent.status_code
            exchange.response_headers = reframe_headers(sent.headers, message.headers, body if complete else None)

        response_headers = strip_hop_by_hop(CIMultiDict(sent.headers))
        declared = response_headers.popall('Content-Length', None)

        if declared and complete:
            response_headers['Content-Length'] = declared[0] if request.method == 'HEAD' else str(len(body))

        response = RelayedResponse(
            status  = sent.status_code,
            reason  = sent.reason or None,
            headers = response_headers,
        )

        error: Optional[str] = None

        try:
            await response.prepare(request)

            if body:
                exchange.response.feed(body)
                await response.write(body)

            if not complete:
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
