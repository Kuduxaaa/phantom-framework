"""
A Phantom application on a real port, for Bridge tests that need real
streaming (SSE through httpx, the reference client).

The test client buffers whole responses, so an endless event stream
needs a real server: `serve` starts uvicorn on a free port with an
isolated database and runs an async scenario against it.
"""

import asyncio

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional

import uvicorn

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.database import build_engine
from app.main import create_app
from app.schemas.connections import TokenCreate
from app.services.agents import AgentServices
from tests.conftest import _create_schema, free_port


@dataclass
class Live:
    """
    A running application.

    Attributes:
        application: The FastAPI application.
        base: Base URL, e.g. `http://127.0.0.1:53211`.
    """

    application: Any
    base:        str

    @property
    def container(self) -> Any:
        """
        The runtime container.
        """

        return self.application.state.container

    async def agents(self, function: Callable) -> Any:
        """
        Run `function(AgentServices)` in a unit of work.
        """

        async with self.container.session_factory() as session:
            return await function(AgentServices(session, self.container.bus, self.container.agents))

    async def token(self, name: str = 'live', preset: str = 'research_assistant') -> Any:
        """
        Issue a token on every workspace; the issued token.
        """

        return await self.agents(lambda services: services.tokens.create(TokenCreate(name=name, preset=preset)))


async def serve(tmp_path: Path, scenario: Callable[[Live], Awaitable[Any]], overrides: Optional[Dict[str, Any]] = None) -> Any:
    """
    Run a scenario against an application on a real port.

    Args:
        tmp_path: Test directory.
        scenario: `async (live) -> result`.
        overrides: Extra settings (a short heartbeat, say).

    Returns:
        The scenario's result.
    """

    settings = Settings(
        DATABASE_URL    = f'sqlite+aiosqlite:///{(tmp_path / "bridge.db").as_posix()}',
        PROXY_PORT      = free_port(),
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
        **(overrides or {}),
    )

    await _create_schema(settings.DATABASE_URL)

    application = create_app(settings, async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False))
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(application, host='127.0.0.1', port=port, log_level='warning', timeout_graceful_shutdown=2))
    task = asyncio.create_task(server.serve())

    while not server.started:
        await asyncio.sleep(0.05)

    try:
        return await scenario(Live(application, f'http://127.0.0.1:{port}'))

    finally:
        server.should_exit = True
        await task
