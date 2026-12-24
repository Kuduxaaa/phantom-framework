"""
Bearer authentication of the MCP endpoint (`docs/agents/authentication.md`).

Every request to `/mcp` and `/api/v1/mcp` must carry
`Authorization: Bearer phm_pat_…` for a token that exists, is not revoked
and has not expired. The token is verified on every request (the endpoint
is stateless), so a revocation applies to the next request. A refused
request gets `401` with the error body and

    WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource/mcp"

The principal is stored in the ASGI scope for `app.mcp.principal`, which
sets it for each MCP handler. In development mode (`PHANTOM_MCP_AUTH=dev`)
no token is needed and every request acts with every grant; hard
user-only rules still apply. While the user has turned MCP off
(`mcp.enabled`), every request gets `503 mcp_disabled` before its token
is looked at, in either mode.
"""

import ipaddress
import logging

from typing import Dict, Optional

from starlette.types import ASGIApp, Receive, Scope, Send

from fastapi.responses import JSONResponse

from app.api.errors import error_body
from app.config import Settings
from app.core.agents.principal import DEV
from app.core.agents.switch import McpDisabledError
from app.core.config_key import ConfigKeyError
from app.core.exceptions import AuthenticationError
from app.mcp.principal import SCOPE_KEY
from app.runtime.container import Container
from app.services.agents import AgentServices


logger = logging.getLogger('phantom.mcp.auth')

METADATA_PATH = '/.well-known/oauth-protected-resource'


def headers_of(scope: Scope) -> Dict[str, str]:
    """
    Request headers, lower-case names.
    """

    return {key.decode('latin-1').lower(): value.decode('latin-1') for key, value in scope.get('headers') or []}


def bearer(headers: Dict[str, str]) -> Optional[str]:
    """
    The credential of an `Authorization: Bearer` header, if any.
    """

    scheme, _, credential = headers.get('authorization', '').partition(' ')

    if scheme.lower() != 'bearer':
        return None

    return credential.strip() or None


def metadata_url(scope: Scope, headers: Dict[str, str]) -> str:
    """
    The protected resource metadata URL of the requested endpoint.
    """

    host = headers.get('host', 'localhost')

    return f'{scope.get("scheme", "http")}://{host}{METADATA_PATH}{scope.get("path", "")}'


class McpAuthentication:
    """
    ASGI wrapper authenticating every MCP request.

    Attributes:
        app: The MCP ASGI application.
        container: Runtime container.
    """

    def __init__(self, app: ASGIApp, container: Container):
        self.app = app
        self.container = container

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """
        Authenticate, then hand the request to the MCP application.
        """

        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        if not await self.enabled():
            error = McpDisabledError()
            response = JSONResponse(status_code=503, content=error_body(error.code, error.message, error.details))
            await response(scope, receive, send)
            return

        if self.container.agents.dev_mode:
            scope[SCOPE_KEY] = DEV
            await self.app(scope, receive, send)
            return

        headers = headers_of(scope)
        client = scope.get('client')

        try:
            async with self.container.session_factory() as session:
                services = AgentServices(session, self.container.bus, self.container.agents)
                scope[SCOPE_KEY] = await services.auth.authenticate(bearer(headers), client[0] if client else None)

        except AuthenticationError as error:
            await self.refuse(scope, receive, send, headers, error)
            return

        except ConfigKeyError as error:
            logger.error('MCP authentication unavailable: %s', error)
            response = JSONResponse(status_code=503, content=error_body('unavailable', 'The configuration key is unusable; see the backend log'))
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)

    async def enabled(self) -> bool:
        """
        Whether the user lets agents in (`mcp.enabled`).
        """

        async with self.container.session_factory() as session:
            return await AgentServices(session, self.container.bus, self.container.agents).switch.enabled()

    @staticmethod
    async def refuse(scope: Scope, receive: Receive, send: Send, headers: Dict[str, str], error: AuthenticationError) -> None:
        """
        Answer 401 with the error body and the Bearer challenge.
        """

        challenge = f'Bearer resource_metadata="{metadata_url(scope, headers)}"'

        if error.code != 'unauthenticated':
            challenge += f', error="invalid_token", error_description="{error.message}"'

        response = JSONResponse(
            status_code = 401,
            content     = error_body(error.code, error.message, error.details),
            headers     = {'WWW-Authenticate': challenge},
        )

        await response(scope, receive, send)


def binds_loopback(host: str) -> bool:
    """
    Whether a bind address only accepts local connections (`0.0.0.0` and
    `::` listen on every interface, so they do not).
    """

    name = host.strip('[]').lower()

    if name == 'localhost':
        return True

    try:
        return ipaddress.ip_address(name).is_loopback

    except ValueError:
        return False


class DevModeRefused(RuntimeError):
    """
    The development MCP mode was requested on a non-loopback address.
    """


def check_mode(settings: Settings) -> None:
    """
    Refuse the development mode unless the API binds to loopback, and
    warn about it on every start.

    Args:
        settings: Application settings.

    Raises:
        DevModeRefused: `PHANTOM_MCP_AUTH=dev` with a non-loopback
            `API_HOST`.
    """

    if settings.MCP_AUTH != 'dev':
        return

    if not binds_loopback(settings.API_HOST):
        raise DevModeRefused(
            f'PHANTOM_MCP_AUTH=dev is refused: the API binds to {settings.API_HOST}, not loopback. '
            'Use tokens (Settings > Connections > MCP tokens).'
        )

    logger.warning(
        'MCP development mode: requests to /mcp need no token and act with every grant. '
        'Hard user-only rules still apply. Unset PHANTOM_MCP_AUTH to require tokens.'
    )
