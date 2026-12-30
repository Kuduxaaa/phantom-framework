"""
MCP over a real HTTP server: a token-authenticated listen stream is
closed when its token is revoked or its agent disconnected, and the
stdio bridge's transport carries the token.
"""

import asyncio
import json

from pathlib import Path
from typing import Any, Awaitable, Callable, Tuple

import anyio
import pytest
import uvicorn

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.database import build_engine
from app.main import create_app
from app.mcp.bridge import auth_headers
from app.schemas.connections import TokenCreate
from app.services.agents import AgentServices
from tests.conftest import _create_schema, free_port


Scenario = Callable[..., Awaitable[Any]]


async def serve(tmp_path: Path, scenario: Scenario) -> Any:
    """
    Run an application on a real port, issue a token and run a scenario.

    The scenario gets the application, the MCP URL, the token, its id and
    `services(fn)`, which runs `fn(AgentServices)` in a unit of work of
    the application.
    """

    settings = Settings(
        DATABASE_URL    = f'sqlite+aiosqlite:///{(tmp_path / "streams.db").as_posix()}',
        PROXY_PORT      = free_port(),
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
    )

    await _create_schema(settings.DATABASE_URL)

    application = create_app(settings, async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False))
    container = application.state.container
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(application, host='127.0.0.1', port=port, log_level='warning'))
    task = asyncio.create_task(server.serve())

    while not server.started:
        await asyncio.sleep(0.05)

    async def services(function: Callable) -> Any:
        """
        Run a use case of the agent services.
        """

        async with container.session_factory() as session:
            return await function(AgentServices(session, container.bus, container.agents))

    issued = await services(lambda agent: agent.tokens.create(TokenCreate(name='Streams', preset='full_access')))

    try:
        return await scenario(application, f'http://127.0.0.1:{port}/mcp', issued.plaintext, issued.token.id, services)

    finally:
        server.should_exit = True
        await task


def connect(url: str, token: str) -> Client:
    """
    An MCP client sending the token, like the stdio bridge does.
    """

    return Client(streamable_http_client(url, http_client=create_mcp_http_client(headers=auth_headers(token))), cache=None)


async def listen_until_closed(application: Any, url: str, token: str, close: Callable[[], Awaitable[Any]]) -> Tuple[bool, int]:
    """
    Open a listen stream, close it from the user side, and report whether
    the stream ended and how many streams stay open.
    """

    ended = False

    async with connect(url, token) as session:
        assert 'error' not in json.loads((await session.call_tool('workspace_get', {})).content[0].text)

        async with session.listen(resource_subscriptions=['phantom://workspace']) as stream:
            assert application.state.container.agents.streams.count() == 1

            await close()

            try:
                with anyio.fail_after(30):
                    async for _event in stream:
                        pass

                ended = True

            except TimeoutError:
                ended = False

            except Exception:
                ended = True

    return ended, application.state.container.agents.streams.count()


@pytest.mark.parametrize('how', ['revoke', 'disconnect'])
def test_closing_from_the_user_side_ends_the_listen_stream(tmp_path: Path, how: str) -> None:
    """
    Revoking the token or disconnecting the agent ends its open stream;
    after a revocation the next request is refused.
    """

    async def scenario(application, url, token, token_id, services):
        """
        Listen, close, then try again.
        """

        async def close() -> None:
            """
            The user's action.
            """

            if how == 'revoke':
                await services(lambda agent: agent.tokens.revoke(token_id))
            else:
                listed = await services(lambda agent: agent.registry.list())
                await services(lambda agent: agent.registry.disconnect(listed[0].id))

        ended, still_open = await listen_until_closed(application, url, token, close)
        refused = None

        if how == 'revoke':
            try:
                async with connect(url, token) as session:
                    await session.list_tools()

            except Exception as error:
                refused = error

        return ended, still_open, refused

    ended, still_open, refused = asyncio.run(serve(tmp_path, scenario))

    assert ended and still_open == 0
    assert (refused is not None) == (how == 'revoke')


def test_bridge_headers_carry_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    The bridge reads PHANTOM_MCP_TOKEN and sends it as a bearer token.
    """

    monkeypatch.setenv('PHANTOM_MCP_TOKEN', ' phm_pat_example ')

    assert auth_headers() == {'Authorization': 'Bearer phm_pat_example'}
    assert auth_headers('explicit') == {'Authorization': 'Bearer explicit'}

    monkeypatch.delenv('PHANTOM_MCP_TOKEN')

    assert auth_headers() == {}
