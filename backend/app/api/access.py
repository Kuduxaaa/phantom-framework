"""
The access token of an exposed workstation (`docs/reference/access.md`).

When `PHANTOM_ACCESS_TOKEN` is set, every request to the REST API and
the realtime socket must prove it knows the token: by the session
cookie the sign-in route sets (HttpOnly, SameSite=Strict), or by
`Authorization: Bearer <token>` from scripts. The cookie holds an HMAC of
the token, never the token itself. Sign-in, its status and the health
check stay open; `/mcp` and the Bridge keep their own agent-token
authentication, so there an agent needs only its own token. With no
token configured no sign-in is asked: the workstation is meant for loopback,
and the launcher refuses a non-loopback address without a token.
"""

import hashlib
import hmac
import time

from collections import deque
from typing import Deque, Dict, Iterable, Optional

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.errors import error_body
from app.core.agents.tokens import PREFIX


COOKIE = 'phantom_access'

FAILURE_WINDOW = 600.0

MAX_FAILURES = 10
"""
Failed sign-ins one client address may make in FAILURE_WINDOW seconds
before further attempts are refused with 429.
"""


def session_value(token: str) -> str:
    """
    The session cookie for a token: an HMAC, so the cookie is not the
    token and changing the token signs everyone out.
    """

    return hmac.new(token.encode('utf-8'), b'phantom-session-v1', hashlib.sha256).hexdigest()


def cookie_of(header: Optional[str]) -> Optional[str]:
    for part in (header or '').split(';'):
        name, _, value = part.strip().partition('=')

        if name == COOKIE:
            return value

    return None


def carries_agent_token(scope: Scope) -> bool:
    """
    Whether a request presents an agent token, valid or not.
    """

    return any(key.lower() == b'authorization' and value.strip().lower().startswith(b'bearer ' + PREFIX.encode()) for key, value in scope.get('headers', []))


class Attempts:
    """
    Failed sign-ins per client address, in a sliding window.
    """

    def __init__(self) -> None:
        self._failures: Dict[str, Deque[float]] = {}

    def blocked(self, client: str) -> bool:
        window = self._failures.get(client)
        now = time.monotonic()

        while window and now - window[0] > FAILURE_WINDOW:
            window.popleft()

        return bool(window) and len(window) >= MAX_FAILURES

    def failed(self, client: str) -> None:
        self._failures.setdefault(client, deque()).append(time.monotonic())

    def cleared(self, client: str) -> None:
        self._failures.pop(client, None)


class AccessGuard:
    """
    ASGI middleware requiring the access token on the API when one is
    configured. `open_prefixes` are routes that check their own
    credential instead (the worker protocol checks its environment token).
    An agent token is refused everywhere but on `agent_paths`: exact, or all
    below one that ends with a slash.
    """

    def __init__(self, app: ASGIApp, token: Optional[str], prefix: str, open_paths: Iterable[str], open_prefixes: Iterable[str] = (), agent_paths: Iterable[str] = ()):
        self.app = app
        self.token = token
        self.prefix = prefix
        self.open_paths = frozenset(open_paths)
        self.open_prefixes = tuple(open_prefixes)
        self.expected = session_value(token) if token else None
        self.agent_paths = tuple(agent_paths)

    def allows(self, scope: Scope) -> bool:
        path = scope.get('path', '')

        if self.token is None or not path.startswith(self.prefix) or path in self.open_paths or path.startswith(self.open_prefixes):
            return True

        if scope['type'] == 'http' and self.for_agents(path) and carries_agent_token(scope):
            return True

        headers = {key.decode('latin-1').lower(): value.decode('latin-1') for key, value in scope.get('headers', [])}
        bearer = headers.get('authorization', '')

        if bearer.lower().startswith('bearer ') and hmac.compare_digest(bearer[7:].strip().encode(), self.token.encode()):
            return True

        cookie = cookie_of(headers.get('cookie'))

        return cookie is not None and self.expected is not None and hmac.compare_digest(cookie.encode(), self.expected.encode())

    def names_agent(self, scope: Scope) -> bool:
        """
        Whether a REST request carries an agent token. Those routes act
        for the user, so taking it would give the agent everything and
        record what it does as the user's.
        """

        path = scope.get('path', '')

        if not path.startswith(self.prefix) or path.startswith(self.open_prefixes):
            return False

        return not self.for_agents(path) and carries_agent_token(scope)

    def for_agents(self, path: str) -> bool:
        """
        Whether the routes of a path authenticate agent tokens themselves.
        """

        return any(path.rstrip('/') == allowed.rstrip('/') or (allowed.endswith('/') and path.startswith(allowed)) for allowed in self.agent_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] == 'http' and self.names_agent(scope):
            response = JSONResponse(status_code=403, content=error_body('agent_token', 'Agent tokens work on /mcp and the Bridge, not on the REST API, which acts for the user.'))
            await response(scope, receive, send)
            return

        if scope['type'] not in ('http', 'websocket') or self.allows(scope):
            await self.app(scope, receive, send)
            return

        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 4401, 'reason': 'Sign in first'})
            return

        response = JSONResponse(status_code=401, content=error_body('login_required', 'This workstation needs its access token. Sign in first.'))
        await response(scope, receive, send)
