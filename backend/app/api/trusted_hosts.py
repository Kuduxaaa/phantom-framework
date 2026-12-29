"""
Host header check that understands IPv6 literals.

Starlette's `TrustedHostMiddleware` takes everything before the first `:`
as the host, so `[::1]:8000` becomes `[` and the IPv6 loopback is refused.
This middleware parses the header properly and otherwise behaves the same:
requests whose Host is not listed get a 400 before reaching the app,
which protects the loopback API from DNS rebinding.
"""

from typing import Iterable, Optional

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.errors import error_body


def host_of(header: str) -> Optional[str]:
    """
    The host part of a Host header.

    Args:
        header: Raw header value, e.g. `localhost:8000` or `[::1]:8000`.

    Returns:
        Lower-cased host, with IPv6 literals in brackets; None when the
        header is malformed.
    """

    value = header.strip().lower()

    if value.startswith('['):
        end = value.find(']')

        if end < 0:
            return None

        rest = value[end + 1:]

        if rest and not (rest.startswith(':') and rest[1:].isdigit()):
            return None

        return value[:end + 1]

    host, _, port = value.partition(':')

    if port and not port.isdigit():
        return None

    return host or None


class TrustedHosts:
    """
    ASGI middleware that refuses requests for hosts that are not listed.

    Args:
        app: Wrapped application.
        allowed: Accepted hosts (`*` accepts any). IPv6 literals in
            brackets, e.g. `[::1]`.
    """

    def __init__(self, app: ASGIApp, allowed: Iterable[str]):
        self.app = app
        self.allowed = {host.strip().lower() for host in allowed}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        Check the Host header of HTTP and WebSocket requests.
        """

        if scope['type'] not in ('http', 'websocket') or '*' in self.allowed:
            await self.app(scope, receive, send)

            return

        header = next((value.decode('latin-1') for name, value in scope.get('headers', []) if name == b'host'), '')

        if host_of(header) in self.allowed:
            await self.app(scope, receive, send)

            return

        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})

            return

        await JSONResponse(error_body('invalid_host', 'Invalid host header'), status_code=400)(scope, receive, send)
