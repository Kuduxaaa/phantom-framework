"""
Phantom API application.

`create_app` builds a fully wired FastAPI application. The runtime container
(event bus, scan runner, proxy) lives on `app.state` and is started and
stopped by the lifespan handler, so every application instance, including
test instances, is isolated. The MCP server is built on the same container
and served at `/mcp`, so agents and the interface share one live state.
Stopping is bounded by `SHUTDOWN_LIMIT`, so a part that does not stop in
time cannot keep a reloading worker from exiting.
"""

from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.access import AccessGuard, Attempts
from app.api.agent_auth import check_mode
from app.api.body_limit import FRAMING, BodyLimitMiddleware
from app.api.pagination import PaginationMiddleware
from app.api.errors import register_error_handlers
from app.api.security import OriginGuardMiddleware
from app.api.trusted_hosts import TrustedHosts
from app.api.v1 import api_router
from app.config import Settings, settings as default_settings
from app.core.har.limits import MAX_HAR_BYTES
from app.core.tracing import TraceMiddleware
from app.database import SessionFactory, engine
from app.mcp.server import build_server as build_mcp_server, mount as mount_mcp
from app.runtime.background import start_background_jobs
from app.runtime.container import Container
from app.services.scope_service import apply_scope_dates
from app.utils.logger import logger


SHUTDOWN_LIMIT = 8


def create_app(
    settings:        Optional[Settings] = None,
    session_factory: Optional[async_sessionmaker[AsyncSession]] = None,
) -> FastAPI:
    """
    Build the API application.

    Args:
        settings: Settings to use (defaults to environment settings).
        session_factory: Session factory to use (defaults to the app engine).

    Returns:
        Configured FastAPI application.
    """

    settings = settings or default_settings

    check_mode(settings)

    container = Container.build(settings, session_factory or SessionFactory)
    mcp_server, requirements = build_mcp_server(container)

    container.providers.bind(mcp_server, requirements, lambda: container.proxy.status().bind_port)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        """
        Start and stop the runtime container, the background jobs and the
        MCP session manager. What a failed start had already opened is
        stopped too.
        """

        logger.info('Starting %s %s', settings.PROJECT_NAME, settings.VERSION)

        try:
            await container.start()
            await apply_scope_dates(container.session_factory, container.bus)
            start_background_jobs(container)

            async with mcp_server.session_manager.run():
                yield

        finally:
            await container.background.stop(SHUTDOWN_LIMIT)
            await container.stop(SHUTDOWN_LIMIT)

            if session_factory is None:
                await engine.dispose()

            logger.info('Stopped %s', settings.PROJECT_NAME)

    app = FastAPI(
        title    = settings.PROJECT_NAME,
        version  = settings.VERSION,
        debug    = settings.DEBUG,
        lifespan = lifespan,
    )

    app.state.container = container
    app.state.mcp = mcp_server
    app.state.mcp_requirements = requirements
    app.state.access_attempts = Attempts()

    app.add_middleware(PaginationMiddleware, prefix=settings.API_V1_PREFIX)
    app.add_middleware(BodyLimitMiddleware, default=settings.API_MAX_BODY_BYTES, routes=(
        ('POST', rf'{settings.API_V1_PREFIX}/files(/upload)?', settings.FILES_MAX_BYTES + FRAMING),
        ('PUT', rf'{settings.API_V1_PREFIX}/files/\d+/content', settings.FILES_MAX_BYTES + FRAMING),
        ('POST', rf'{settings.API_V1_PREFIX}/flows/import', MAX_HAR_BYTES + FRAMING),
    ))
    app.add_middleware(
        AccessGuard,
        token      = settings.ACCESS_TOKEN.get_secret_value() if settings.ACCESS_TOKEN else None,
        prefix     = settings.API_V1_PREFIX,
        open_paths = (f'{settings.API_V1_PREFIX}/access/session', f'{settings.API_V1_PREFIX}/system/health'),
        open_prefixes = (f'{settings.API_V1_PREFIX}/workers/', f'{settings.API_V1_PREFIX}/oob/'),
        agent_paths   = (f'{settings.API_V1_PREFIX}/mcp', f'{settings.API_V1_PREFIX}/bridge/'),
    )
    app.add_middleware(OriginGuardMiddleware, allowed_origins=settings.CORS_ORIGINS)
    app.add_middleware(TrustedHosts, allowed=settings.ALLOWED_HOSTS)

    app.add_middleware(
        CORSMiddleware,
        allow_origins     = settings.CORS_ORIGINS,
        allow_credentials = False,
        allow_methods     = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
        allow_headers     = ['Content-Type', 'Idempotency-Key', 'Last-Event-ID', 'traceparent'],
        expose_headers    = ['traceparent', 'Server-Timing'],
    )
    app.add_middleware(TraceMiddleware, slow_ms=settings.TRACE_SLOW_MS)

    register_error_handlers(app)
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    mount_mcp(app, mcp_server, container)

    return app


app = create_app()
