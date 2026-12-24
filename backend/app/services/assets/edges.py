"""
Relations written from drafts.

An edge is matched on (source asset, relation, peer kind, peer id). A
new edge is created with the source kind as its origin; an existing one
counts the evidence only when its source record was new to the assets
(re-reading a finding on every sync does not inflate it). A technology
whose version on a host changes is recorded in the technology's history
(`changed`, with the host and both versions), and a known host that
resolves to a new address is recorded in the host's history.
"""

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from app.core.assets.drafts import Evidence, RelationDraft
from app.core.assets.types import EventKind, PeerKind, RelationKind
from app.models import AssetRelation, ResearchAsset
from app.repositories import AssetRelationRepository
from app.repositories.asset_relation import EdgeKey
from app.services.assets.access import utc


if TYPE_CHECKING:
    from app.services.assets.records import Source
    from app.services.assets.writer import AssetWriter


def ends(writer: 'AssetWriter', draft: RelationDraft) -> Optional[Tuple[ResearchAsset, Optional[ResearchAsset], int]]:
    """
    (source asset, target asset, peer id) of a draft, or None when an
    end was not written (a bound skipped it).
    """

    source = writer.resolved.get(draft.source)

    if source is None:
        return None

    if draft.peer_kind != PeerKind.ASSET:
        return (source, None, int(draft.peer_id)) if draft.peer_id is not None else None

    target = writer.resolved.get(draft.target) if draft.target is not None else None

    if target is None or target.id == source.id:
        return None

    return source, target, target.id


def version_change(writer: 'AssetWriter', edge: AssetRelation, source: ResearchAsset, target: Optional[ResearchAsset], details: Dict[str, Any]) -> Dict[str, Any]:
    """
    The edge's new details; a new version of a used technology is
    recorded in the technology's history.
    """

    merged = {**(edge.details or {}), **{key: value for key, value in details.items() if value not in (None, '')}}
    previous = (edge.details or {}).get('version')
    current = details.get('version')

    if edge.relation == RelationKind.USES.value and target is not None and current and previous and current != previous:
        writer.event(target, EventKind.CHANGED, field='version', host=source.key, previous=previous, current=current)

    return merged


def resolution_change(writer: 'AssetWriter', existing: Dict[EdgeKey, AssetRelation], start: ResearchAsset, target: Optional[ResearchAsset], draft: RelationDraft) -> None:
    """
    A host already known that now resolves somewhere new is recorded in
    its history (`changed`, field `resolves_to`, with what it resolved to
    before), so DNS changes stay visible.
    """

    if draft.relation != RelationKind.RESOLVES_TO or target is None or start.id in writer.created:
        return

    before = sorted(
        edge.details.get('target_key') or str(edge.target_asset_id)
        for (source_id, relation, _kind, _peer), edge in existing.items()
        if source_id == start.id and relation == RelationKind.RESOLVES_TO.value
    )

    if before:
        writer.event(start, EventKind.CHANGED, field='resolves_to', previous=before[:10], current=target.key)


async def write_relations(writer: 'AssetWriter', items: List[Tuple['Source', Evidence]]) -> None:
    """
    Create or count the edges of written evidence.

    Args:
        writer: The writer that resolved the assets (its `fresh` flags
            line up with `items`).
        items: (source, evidence) pairs.
    """

    if not any(evidence.relations for _source, evidence in items):
        return

    sources = [writer.resolved[draft.source].id for _source, evidence in items for draft in evidence.relations if draft.source in writer.resolved]
    existing: Dict[EdgeKey, AssetRelation] = await AssetRelationRepository(writer.session).by_keys(sources)
    for index, (source, evidence) in enumerate(items):
        fresh = writer.fresh[-len(items) + index] if writer.fresh else False

        for draft in evidence.relations:
            pair = ends(writer, draft)

            if pair is None:
                continue

            start, target, peer_id = pair
            key = (start.id, draft.relation.value, draft.peer_kind.value, peer_id)
            edge = existing.get(key)
            at = utc(source.observed_at)

            if edge is None:
                edge = AssetRelation(
                    source_asset_id   = start.id,
                    target_asset_id   = target.id if target is not None else None,
                    relation          = draft.relation.value,
                    peer_kind         = draft.peer_kind.value,
                    peer_id           = peer_id,
                    origin            = source.kind.value,
                    sources           = {source.kind.value: 1},
                    confidence        = draft.confidence,
                    observation_count = 1,
                    first_seen_at     = at,
                    last_seen_at      = at,
                    details           = {**{key: value for key, value in draft.details.items() if value not in (None, '')}, **({'target_key': target.key} if target is not None and draft.relation == RelationKind.RESOLVES_TO else {})},
                )
                writer.session.add(edge)
                resolution_change(writer, existing, start, target, draft)
                existing[key] = edge
                writer.stats.relations_created += 1

                continue

            if not fresh:
                continue

            counts = dict(edge.sources or {})
            counts[source.kind.value] = int(counts.get(source.kind.value, 0)) + 1
            edge.sources = counts
            edge.observation_count = int(edge.observation_count or 0) + 1
            edge.confidence = max(float(edge.confidence or 0.0), draft.confidence)
            edge.first_seen_at = min(utc(edge.first_seen_at), at)
            edge.last_seen_at = max(utc(edge.last_seen_at), at)
            edge.details = version_change(writer, edge, start, target, draft.details)
