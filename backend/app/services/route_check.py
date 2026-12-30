"""
A checked project's own routes against what a scan or the proxy has
actually reached on a target (`docs/guides/findings.md`, "Source
code"): one slice of mapping code to runtime evidence — a route the
code defines that nothing has reached yet, and an endpoint that
answered but matches no route the check found.

Nothing here is itself a finding: a route list is not a weakness, so
this only produces notes alongside whatever **Check source code…**
already reports. It says nothing at all when the check found no route
in the code, since silence then means nothing was read for this, not
that every endpoint is covered.

`reached_at` answers the other way round, when somebody asks: the
address at which one route was really reached.
"""

from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.assets.keys import origin
from app.core.assets.paths import PLACEHOLDER, template_path
from app.core.assets.types import AssetType, RelationKind
from app.models.asset_graph import AssetRelation
from app.models.proxy_flow import FlowKind, FlowSource, ProxyFlow
from app.models.research_asset import ResearchAsset


SHOWN = 5

READ = 5_000
"""
Most different paths `reached_at` looks through.
"""

ABSENT = (404, 405, 410)
"""
Answers that show no route behind an address.
"""

OBSERVED = (FlowSource.PROXY, FlowSource.IMPORT, FlowSource.SCAN)

Endpoint = Tuple[str, str]
"""Method, path template."""


async def endpoints_on(session: AsyncSession, identifier: str) -> FrozenSet[Endpoint]:
    """
    `(method, path template)` of every endpoint a scan or the proxy
    has recorded as reached on this target.
    """

    host, endpoint = aliased(ResearchAsset), aliased(ResearchAsset)
    name = identifier.strip().lower()
    where = host.host.endswith(name[1:], autoescape=True) if name.startswith('*.') else host.host == name
    rows = await session.execute(
        select(endpoint.attributes)
        .select_from(AssetRelation)
        .join(host, host.id == AssetRelation.source_asset_id)
        .join(endpoint, endpoint.id == AssetRelation.target_asset_id)
        .where(AssetRelation.relation == RelationKind.EXPOSES.value, endpoint.asset_type == AssetType.ENDPOINT.value, where)
    )

    return frozenset(
        (str(attributes['method']), str(attributes['path']))
        for (attributes,) in rows
        if (attributes or {}).get('method') and (attributes or {}).get('path')
    )


async def reached_at(session: AsyncSession, identifier: str, route: Mapping[str, Any]) -> Optional[str]:
    """
    The address at which a scan or the proxy really reached a route.

    Read from the HTTP history when asked, so a route reached after its
    code was checked counts too. Nothing is built from the template: a
    route nobody requested has no address.

    Args:
        session: Database session.
        identifier: The target's host, or `*.` and a domain.
        route: `{method, path}` as `evidence.code.route` holds it.

    Returns:
        `scheme://host[:port]/path` without its query, the newest one
        answered without an error if there is one; None when no answered
        request matches the route.
    """

    method, template = str(route.get('method') or '').upper(), str(route.get('path') or '')
    name = identifier.strip().lower()

    if not method or not template.startswith('/') or not name:
        return None

    path = ProxyFlow.path
    rows = await session.execute(
        select(ProxyFlow.scheme, ProxyFlow.host, ProxyFlow.port, path)
        .where(
            ProxyFlow.host.endswith(name[1:], autoescape=True) if name.startswith('*.') else ProxyFlow.host == name,
            ProxyFlow.method == method,
            ProxyFlow.kind == FlowKind.HTTP.value,
            ProxyFlow.source.in_(OBSERVED),
            ProxyFlow.status_code > 0,
            ProxyFlow.status_code.not_in(ABSENT),
            path.startswith(template.split(PLACEHOLDER, 1)[0], autoescape=True),
        )
        .group_by(ProxyFlow.scheme, ProxyFlow.host, ProxyFlow.port, path)
        .order_by(func.min(case((ProxyFlow.status_code < 400, 0), else_=1)), func.max(ProxyFlow.id).desc())
        .limit(READ)
    )

    for scheme, host, port, reached in rows:
        if template_path(reached) == template:
            return f'{origin(scheme, host, port)}{reached.split("?", 1)[0].split("#", 1)[0]}'

    return None


def shown(pairs: List[Endpoint]) -> str:
    named = sorted(f'{method} {path}' for method, path in pairs)
    more = f' and {len(named) - SHOWN} more' if len(named) > SHOWN else ''

    return f'{", ".join(named[:SHOWN])}{more}'


def route_notes(routes: List[Dict[str, Any]], observed: FrozenSet[Endpoint]) -> List[str]:
    """
    Notes comparing the routes a check found in the code to what has
    actually been reached, for **Check source code…** to show
    alongside its other notes.
    """

    if not routes:
        return []

    code = {(str(item['method']), str(item['path'])) for item in routes}
    unreached = list(code - observed)
    uncovered = list(observed - code)
    notes = [f'{len(code)} route{"" if len(code) == 1 else "s"} found in the code, {len(code) - len(unreached)} already reached by a scan or the proxy']

    if unreached:
        notes.append(f'Not yet reached: {shown(unreached)}')

    if uncovered:
        notes.append(f'Answered but match no route the check found: {shown(uncovered)}')

    return notes
