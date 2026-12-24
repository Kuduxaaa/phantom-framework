"""
Collect the entry points each interface actually offers.

- REST: the route table of an application built by `create_app` (nothing
  is started and no database is opened).
- MCP: the tools, resources and resource templates registered on that
  application's MCP server.
- GUI: the endpoint functions in `frontend/src/api/resources.ts`, plus
  URLs built from `API_BASE` elsewhere in the interface (downloads, the
  WebSocket).
"""

import asyncio
import re
import tempfile

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, Set, Tuple

from fastapi.routing import APIRoute, APIWebSocketRoute

from app.config import Settings
from app.main import create_app


BACKEND = Path(__file__).resolve().parents[2]

REPOSITORY = BACKEND.parent

FRONTEND_SRC = REPOSITORY / 'frontend' / 'src'

RESOURCES_TS = FRONTEND_SRC / 'api' / 'resources.ts'

GROUP = re.compile(r'export const (\w+) = \{(.*?)\n\}', re.DOTALL)

FUNCTION = re.compile(
    r'(\w+):\s*\([^)]*\)\s*=>\s*http\.(get|post|put|patch|delete|upload)(?:<[^>(]*>)?\(\s*([\'`])([^\'`]+)\3',
    re.DOTALL,
)

UPLOAD_METHOD = 'POST'
"""
`http.upload` sends a raw body with POST unless a call passes another method.
"""

API_BASE_URL = re.compile(r'\$\{API_BASE\}(/[^`\s\x22\x27]*)')

TEMPLATE = re.compile(r'\$\{[^}]+\}|\{[^}]+\}')


@dataclass(frozen=True)
class Interfaces:
    """
    What each interface exposes.

    Attributes:
        rest: Route keys such as `GET /flows/{flow_id}`.
        mcp: Tool names, resource URIs and resource URI templates.
        gui: Interface call id -> route shape (`GET /flows/{}`).
        requires: MCP entry -> the grant it needs (`notes.read`).
    """

    rest:     Set[str]
    mcp:      Set[str]
    gui:      Dict[str, str]
    requires: Dict[str, str] = field(default_factory=dict)


def shape(route: str) -> str:
    """
    A route key with every path parameter replaced by `{}`.

    Args:
        route: `METHOD /path` with `{name}` or `${expr}` parameters.

    Returns:
        Comparable route shape.
    """

    return TEMPLATE.sub('{}', route)


def is_branch(route: Any) -> bool:
    """
    Whether a route entry is a lazily included router (FastAPI 0.165+).
    """

    return hasattr(route, 'original_router') and hasattr(route, 'include_context')


def walk_branch(branch: Any) -> Iterator[Tuple[str, Any]]:
    """
    The routes of an included router, with their full paths.

    Args:
        branch: Included router entry.

    Yields:
        (full path, route) for every route below it.
    """

    prefix = branch.include_context.prefix

    for route in branch.original_router.routes:
        if not is_branch(route):
            yield f'{prefix}{route.path}', route

    for child in branch.effective_candidates():
        if is_branch(child):
            yield from walk_branch(child)


def flat_routes(app: Any) -> Iterator[Tuple[str, Any]]:
    """
    Every route of an application with its full path.

    FastAPI 0.165 keeps included routers as lazy branches; older versions
    copy their routes into the application. Both are handled.

    Args:
        app: FastAPI application.

    Yields:
        (full path, route).
    """

    for route in app.routes:
        if is_branch(route):
            yield from walk_branch(route)

        else:
            yield getattr(route, 'path', ''), route


def rest_routes(prefix: str, app) -> Set[str]:
    """
    The REST and WebSocket routes of an application.

    Args:
        prefix: API prefix to strip, e.g. `/api/v1`.
        app: FastAPI application.

    Returns:
        Route keys without the prefix.
    """

    routes: Set[str] = set()

    for full_path, route in flat_routes(app):
        if not full_path.startswith(prefix) or not isinstance(route, (APIRoute, APIWebSocketRoute)):
            continue

        path = full_path[len(prefix):] or '/'

        if isinstance(route, APIWebSocketRoute):
            routes.add(f'WS {path}')

        else:
            routes.update(f'{method} {path}' for method in route.methods if method != 'HEAD')

    return routes


async def mcp_entries(server) -> Set[str]:
    """
    The tools, resources and templates registered on an MCP server.

    Args:
        server: MCPServer.

    Returns:
        Tool names and resource URIs.
    """

    tools = await server.list_tools()
    resources = await server.list_resources()
    templates = await server.list_resource_templates()

    return {
        *(tool.name for tool in tools),
        *(str(resource.uri) for resource in resources),
        *(template.uri_template for template in templates),
    }


def gui_calls() -> Dict[str, str]:
    """
    The REST calls the interface makes.

    Returns:
        Call id -> route shape: `group.function` for `resources.ts`
        functions, `link:<file stem>:<path>` for URLs built from API_BASE.
    """

    calls: Dict[str, str] = {}

    for group, body in GROUP.findall(RESOURCES_TS.read_text(encoding='utf-8')):
        for function, method, _quote, path in FUNCTION.findall(body):
            calls[f'{group}.{function}'] = shape(f'{UPLOAD_METHOD if method == "upload" else method.upper()} {path}')

    for source in sorted([*FRONTEND_SRC.rglob('*.ts'), *FRONTEND_SRC.rglob('*.vue')]):
        if '__tests__' in source.parts:
            continue

        for path in API_BASE_URL.findall(source.read_text(encoding='utf-8')):
            method = 'WS' if source.stem == 'realtime' else 'GET'
            calls[f'link:{source.stem}:{shape(path)}'] = f'{method} {shape(path)}'

    return calls


def collect() -> Tuple[Interfaces, Settings]:
    """
    Build an application in isolation and read every interface.

    Returns:
        The interfaces and the settings used.
    """

    with tempfile.TemporaryDirectory() as scratch:
        settings = Settings(
            DATABASE_URL = f'sqlite+aiosqlite:///{Path(scratch, "parity.db").as_posix()}',
            PROXY_CA_DIR = Path(scratch, 'ca'),
        )

        app = create_app(settings)

        interfaces = Interfaces(
            rest     = rest_routes(settings.API_V1_PREFIX, app),
            mcp      = asyncio.run(mcp_entries(app.state.mcp)),
            gui      = gui_calls(),
            requires = {name: need.label for name, need in app.state.mcp_requirements.items()},
        )

    return interfaces, settings
