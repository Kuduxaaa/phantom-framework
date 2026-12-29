"""
Capture and intercept hooks shared by every relay path.

Starting and finishing a captured exchange, asking the interceptor which
sides are held, holding a message, and recording an edited request as the
one that was sent.
"""

import asyncio

from typing import Awaitable, Callable, Optional
from urllib.parse import urlsplit

from app.core.proxy.capture import BodyBuffer, CapturedExchange, Headers
from app.core.proxy.handler.base import HandlerBase, logger
from app.core.proxy.intercept import (
    Action,
    Decision,
    Direction,
    InterceptPlan,
    Message,
    ReleaseReason,
    RequestMessage,
    ResponseMessage,
)

from app.core.scope_patterns import netloc


CLIENT_WATCH_SECONDS = 0.5

class CaptureMixin(HandlerBase):
    """
    Exchange capture and intercept holds.
    """

    def _emit(self, exchange: CapturedExchange, error: Optional[str] = None) -> None:
        """
        Finish an exchange and hand it to the sink.

        Args:
            exchange: Captured exchange.
            error: Failure description, if any.
        """

        exchange.finish(error)

        if self._sink is None:
            exchange.release()

            return

        try:
            self._sink.submit(exchange)

        except Exception:
            exchange.release()
            logger.exception('Flow sink rejected an exchange')

    def _fail(self, exchange: CapturedExchange, error: BaseException) -> None:
        """
        Record an exchange the relay had to give up, with what it had
        until then; one already recorded stays as it is.
        """

        if exchange.duration_ms is None:
            reason = 'the connection was closed' if isinstance(error, asyncio.CancelledError) else error or type(error).__name__
            self._emit(exchange, f'Relay interrupted: {reason}')

    def _new_exchange(
        self,
        method:       str,
        url:          str,
        headers:      Headers,
        http_version: Optional[str],
    ) -> CapturedExchange:
        """
        Start capturing an exchange for an absolute URL.

        Args:
            method: HTTP method.
            url: Absolute request URL.
            headers: Request headers.
            http_version: Protocol version string.

        Returns:
            New CapturedExchange.
        """

        parts = urlsplit(url)
        scheme = parts.scheme or 'http'
        default_port = 443 if scheme == 'https' else 80

        return CapturedExchange(
            method           = method.upper(),
            scheme           = scheme,
            host             = (parts.hostname or '').lower(),
            port             = parts.port or default_port,
            path             = parts.path or '/',
            query            = parts.query or None,
            http_version     = http_version,
            request_headers  = headers,
            request          = BodyBuffer(self._settings.body_limit, self._settings.budget),
            response         = BodyBuffer(self._settings.body_limit, self._settings.budget),
        )

    async def _refused_by_scope(self, host: str, port: int, url: Optional[str] = None) -> bool:
        """
        Whether strict scope refuses this host and port, or this address
        when it is known.
        """

        refuses = getattr(self._interceptor, 'refuses', None)

        return bool(refuses is not None and await refuses(host.strip('[]'), port, url))

    async def _plan(self, exchange: CapturedExchange, tunnel: bool) -> Optional[InterceptPlan]:
        """
        Ask the interceptor which sides of an exchange are held.

        Args:
            exchange: New exchange.
            tunnel: Whether it runs inside a CONNECT tunnel.

        Returns:
            The plan, or None when nothing is held or no interceptor is set.
        """

        if self._interceptor is None:
            return None

        try:
            return await self._interceptor.plan(exchange.scheme, exchange.host, exchange.port, tunnel, exchange.url)

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception('Interceptor failed to plan %s', exchange.url)

            return None

    async def _hold(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        exchange:  CapturedExchange,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
        gone:      Optional[Callable[[], bool]] = None,
    ) -> Decision:
        """
        Hold a message and wait for its decision. A request that was
        changed on the way, by a rule or by hand, is judged by strict scope
        again on the address it now names, and dropped when that is out.

        Args as `_decide`.
        """

        decision = await self._decide(direction, plan, exchange, request, response, gone)
        message = decision.message

        if direction != 'request' or decision.action is not Action.FORWARD or not isinstance(message, RequestMessage) or message.url == exchange.url:
            return decision

        if not await self._leaves_scope(exchange, message.url):
            return decision

        self._apply_request(exchange, message, message.headers)

        return Decision(Action.DROP, ReleaseReason.SCOPE, message)

    async def _leaves_scope(self, exchange: CapturedExchange, url: str) -> bool:
        """
        Whether strict scope refuses a changed address, on the host it
        names or on the one the connection already goes to.
        """

        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        target = (parts.path or '/') + (f'?{parts.query}' if parts.query else '')
        connected = f'{exchange.scheme}://{netloc(exchange.scheme, exchange.host, exchange.port)}{target}'

        return await self._refused_by_scope(parts.hostname or exchange.host, port, url) or await self._refused_by_scope(exchange.host, exchange.port, connected)

    async def _decide(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        exchange:  CapturedExchange,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
        gone:      Optional[Callable[[], bool]] = None,
    ) -> Decision:
        """
        Rewrite and hold a message.

        Match and replace rules run first: a rewritten message is what the
        intercept shows and what is sent unless the user edits it again.
        Messages the interceptor does not select (filter rules, or a side
        read only for rewriting) are forwarded, rewritten or unchanged,
        without being held or flagged as intercepted.
        While waiting, `gone` is asked twice a second whether the client
        disconnected; then the hold is cancelled, which releases the
        message with reason `cancelled`, and the relay stops.

        Args:
            direction: Which message is held.
            plan: Plan of the exchange.
            exchange: Exchange flagged as intercepted (and edited).
            request: The request.
            response: The response, for response items.

        Returns:
            The decision; an interceptor failure forwards unchanged.
        """

        rewritten = self._rewrite(direction, plan, exchange, request, response)

        if rewritten is not None:
            exchange.edited = True

            if isinstance(rewritten, ResponseMessage):
                response = rewritten

            else:
                request = rewritten

        if not (plan.hold_requests if direction == 'request' else plan.hold_responses):
            return Decision(Action.FORWARD, ReleaseReason.FILTERED, rewritten)

        try:
            selected = self._interceptor.selects(direction, plan, request, response)

        except Exception:
            logger.exception('Interceptor failed to select %s; holding it', exchange.url)
            selected = True

        if not selected:
            return Decision(Action.FORWARD, ReleaseReason.FILTERED, rewritten)

        exchange.intercepted = True

        try:
            decision = await self._watch(self._interceptor.hold(direction, plan, request, response), gone)

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.exception('Interceptor failed to hold %s', exchange.url)
            decision = Decision(Action.FORWARD, ReleaseReason.RELEASE)

        if decision.action is Action.FORWARD and decision.message is None and rewritten is not None:
            decision = Decision(decision.action, decision.reason, rewritten)

        if decision.edited:
            exchange.edited = True

        return decision

    def _rewrite(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        exchange:  CapturedExchange,
        request:   RequestMessage,
        response:  Optional[ResponseMessage],
    ) -> Optional[Message]:
        """
        Ask the interceptor to apply match and replace rules.

        Returns:
            The rewritten message, or None when nothing changed or the
            rules failed (the message then goes on unchanged).
        """

        rewrite = getattr(self._interceptor, 'rewrite', None)

        if rewrite is None:
            return None

        try:
            return rewrite(direction, plan, request, response)

        except Exception:
            logger.exception('Match and replace failed on %s; sending it unchanged', exchange.url)

            return None

    @staticmethod
    async def _watch(waiting: Awaitable[Decision], gone: Optional[Callable[[], bool]]) -> Decision:
        """
        Await a hold, cancelling it when the client goes away.

        Raises:
            asyncio.CancelledError: The client disconnected.
        """

        task = asyncio.ensure_future(waiting)

        if gone is None:
            return await task

        while True:
            done, _pending = await asyncio.wait({task}, timeout=CLIENT_WATCH_SECONDS)

            if done:
                return task.result()

            if gone():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

                raise asyncio.CancelledError('the client disconnected while its message was held')

    @staticmethod
    def _apply_request(exchange: CapturedExchange, message: RequestMessage, headers: Headers) -> None:
        """
        Record an edited request as the one that was sent.

        Args:
            exchange: Exchange to update.
            message: Edited request.
            headers: Headers actually sent.
        """

        parts = urlsplit(message.url)
        scheme = parts.scheme or exchange.scheme

        exchange.method = message.method.upper()
        exchange.scheme = scheme
        exchange.host = (parts.hostname or exchange.host).lower()
        exchange.port = parts.port or (443 if scheme == 'https' else 80)
        exchange.path = parts.path or '/'
        exchange.query = parts.query or None
        exchange.request_headers = list(headers)

    @staticmethod
    def _request_message(exchange: CapturedExchange) -> RequestMessage:
        """
        The request of an exchange as it was sent.

        Args:
            exchange: Exchange whose request was relayed.

        Returns:
            RequestMessage with the captured (possibly partial) body.
        """

        return RequestMessage(
            method        = exchange.method,
            url           = exchange.url,
            http_version  = exchange.http_version,
            headers       = list(exchange.request_headers),
            body          = exchange.request.getvalue(),
            body_complete = not exchange.request.truncated,
        )
