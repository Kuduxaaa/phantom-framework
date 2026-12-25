"""
Rebuild steps: forget the derived evidence before everything is read
again, then mark what no evidence supports any more.

Only derived sources (`app.core.assets.types.DERIVED_SOURCES`) are
forgotten. Imports, manual entries and agent proposals keep their
observations and counts, and no asset, review, custom field or
annotation is deleted.
"""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.assets.scoring import source_confidence
from app.core.assets.types import DERIVED_SOURCES, EventKind
from app.models import AssetEvent, ResearchAsset
from app.repositories import AssetObservationRepository, AssetRelationRepository


DERIVED = {kind.value for kind in DERIVED_SOURCES}


async def reset_derived(session: AsyncSession) -> None:
    """
    Remove derived observations, and derived counts from assets and
    edges; edges only derived evidence supported are deleted, and so are
    parameter names nobody imported, to be read again.

    Args:
        session: Unit of work (flushed, not committed).
    """

    await AssetObservationRepository(session).forget_kinds(DERIVED)

    result = await session.execute(select(ResearchAsset))

    for asset in result.scalars().all():
        kept = {kind: entry for kind, entry in (asset.sources or {}).items() if kind not in DERIVED}
        asset.sources = kept
        asset.observation_count = sum(int(entry.get('count', 0)) for entry in kept.values())
        asset.confidence = source_confidence(kept)

        if not kept and 'parameters' in (asset.attributes or {}):
            asset.attributes = {name: value for name, value in asset.attributes.items() if name != 'parameters'}

    relations = AssetRelationRepository(session)
    dropped = []

    for edge in await relations.of_workspace():
        kept = {kind: count for kind, count in (edge.sources or {}).items() if kind not in DERIVED}

        if not kept:
            dropped.append(edge.id)

            continue

        edge.sources = kept
        edge.observation_count = sum(int(count) for count in kept.values())

    await session.flush()
    await relations.delete_ids(dropped)


async def mark_removed(session: AsyncSession) -> int:
    """
    Mark active assets that no evidence shows any more as removed
    (`active` false, history `removed`).

    Returns:
        Assets marked.
    """

    result = await session.execute(
        select(ResearchAsset).where(ResearchAsset.active.is_(True), ResearchAsset.observation_count == 0)
    )
    gone = list(result.scalars().all())

    for asset in gone:
        asset.active = False
        session.add(AssetEvent(asset_id=asset.id, kind=EventKind.REMOVED.value, actor='system', details={'reason': 'no evidence after rebuild'}))

    await session.flush()

    return len(gone)
