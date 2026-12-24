"""
Request body limits (`docs/reference/api-conventions.md`).

Nothing a client sends is read without a bound. Every request body is
limited to `API_MAX_BODY_BYTES`; the routes that take files are limited
to what those files may be (a workspace file, a HAR archive) plus room for
multipart framing. A declared `Content-Length` over the limit is refused
before anything is read, and a body sent without one is counted as it
arrives and refused the moment it passes the limit, so neither memory
nor temporary files grow beyond it. Refusals answer `413 too_large`
with the limit, also when a framework layer turned the interrupted read
into an answer of its own.
"""

import json
import re

from typing import Iterable, Optional, Pattern, Tuple

from starlette.types import ASGIApp, Message, Receive, Scope, Send


FRAMING = 1024 * 1024


class BodyTooLarge(Exception):
    """
    Raised from `receive` when a body passes its limit.
    """


def refusal(limit: int) -> bytes:
    return json.dumps({'error': {'code': 'too_large', 'message': f'The request body is larger than {limit:,} bytes', 'details': {'limit': limit}}}).encode()


class BodyLimitMiddleware:
    """
    ASGI middleware bounding request bodies per route.
    """

    def __init__(self, app: ASGIApp, default: int, routes: Iterable[Tuple[str, str, int]] = ()):
        self.app = app
        self.default = default
        self.routes: Tuple[Tuple[str, Pattern[str], int], ...] = tuple((method, re.compile(pattern), limit) for method, pattern, limit in routes)

    def limit_for(self, method: str, path: str) -> int:
        """
        The body limit of a route.
        """

        for route_method, pattern, limit in self.routes:
            if method == route_method and pattern.fullmatch(path):
                return limit

        return self.default

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        limit = self.limit_for(scope['method'], scope['path'])
        declared = self.declared(scope)

        if declared is not None and declared > limit:
            await self.refuse(send, limit)
            return

        received = 0
        started = False
        exceeded = False

        async def bounded_receive() -> Message:
            nonlocal received, exceeded

            message = await receive()

            if message['type'] == 'http.request':
                received += len(message.get('body', b''))

                if received > limit:
                    exceeded = True
                    raise BodyTooLarge()

            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started

            if exceeded:
                if message['type'] == 'http.response.start' and not started:
                    started = True
                    await self.refuse(send, limit)

                return

            if message['type'] == 'http.response.start':
                started = True

            await send(message)

        try:
            await self.app(scope, bounded_receive, tracking_send)

        except BodyTooLarge:
            if not started:
                started = True
                await self.refuse(send, limit)

    @staticmethod
    def declared(scope: Scope) -> Optional[int]:
        for name, value in scope.get('headers', []):
            if name == b'content-length':
                try:
                    return int(value)

                except ValueError:
                    return None

        return None

    @staticmethod
    async def refuse(send: Send, limit: int) -> None:
        body = refusal(limit)

        await send({'type': 'http.response.start', 'status': 413, 'headers': [(b'content-type', b'application/json'), (b'content-length', str(len(body)).encode())]})
        await send({'type': 'http.response.body', 'body': body})
