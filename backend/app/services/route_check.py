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
"""

from typing import Any, Dict, FrozenSet, List, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.assets.types import AssetType, RelationKind
from app.models.asset_graph import AssetRelation
from app.models.research_asset import ResearchAsset


SHOWN = 5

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
