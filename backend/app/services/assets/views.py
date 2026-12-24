"""
API representations of assets, observations, relations and history.
"""

from typing import Dict, Iterable, List, Optional

from app.models import Annotation, AssetEvent, AssetObservation, AssetRelation, ResearchAsset
from app.schemas.assets import AssetSummary, EventRead, ObservationRead, PeerRead, RelationRead, SourceSummary
from app.services.assets.access import utc


def summary(asset: ResearchAsset, annotation: Optional[Annotation] = None, finding_count: int = 0) -> AssetSummary:
    """
    An asset as lists show it.
    """

    return AssetSummary(
        id                = asset.id,
        type              = asset.asset_type,
        key               = asset.key,
        value             = asset.value,
        host              = asset.host,
        review            = asset.review,
        scope             = asset.scope,
        active            = bool(asset.active),
        confidence        = float(asset.confidence or 0.0),
        observation_count = int(asset.observation_count or 0),
        first_seen_at     = utc(asset.first_seen_at),
        last_seen_at      = utc(asset.last_seen_at),
        reviewed_at       = utc(asset.reviewed_at) if asset.reviewed_at else None,
        origin            = asset.origin,
        actor             = asset.actor,
        sources           = {kind: SourceSummary(**entry) for kind, entry in (asset.sources or {}).items()},
        attributes        = dict(asset.attributes or {}),
        custom_fields     = dict(asset.custom_fields or {}),
        ownership         = asset.ownership or 'unverified',
        ownership_method  = asset.ownership_method,
        ownership_note    = asset.ownership_note,
        ownership_at      = utc(asset.ownership_at) if asset.ownership_at else None,
        finding_count     = finding_count,
        bookmarked        = bool(annotation.bookmarked) if annotation else False,
        tag_ids           = annotation.tag_ids if annotation else [],
        has_note          = bool(annotation.note) if annotation else False,
    )


def observation_read(row: AssetObservation, exists: Optional[bool] = None) -> ObservationRead:
    """
    One observation.
    """

    return ObservationRead(
        id          = row.id,
        source_kind = row.source_kind,
        source_ref  = row.source_ref,
        source_id   = row.source_id,
        observed_at = utc(row.observed_at),
        confidence  = float(row.confidence or 0.0),
        details     = dict(row.details or {}),
        exists      = exists,
    )


def event_read(row: AssetEvent) -> EventRead:
    """
    One history entry.
    """

    return EventRead(id=row.id, kind=row.kind, actor=row.actor, details=dict(row.details or {}), created_at=utc(row.created_at) if row.created_at else None)


def relation_read(edge: AssetRelation, direction: str, peer: PeerRead) -> RelationRead:
    """
    One edge seen from one of its ends.
    """

    return RelationRead(
        id                = edge.id,
        relation          = edge.relation,
        direction         = direction,
        peer              = peer,
        origin            = edge.origin,
        sources           = dict(edge.sources or {}),
        confidence        = float(edge.confidence or 0.0),
        observation_count = int(edge.observation_count or 0),
        first_seen_at     = utc(edge.first_seen_at),
        last_seen_at      = utc(edge.last_seen_at),
        details           = dict(edge.details or {}),
    )


def by_object(annotations: Iterable[Annotation]) -> Dict[int, Annotation]:
    """
    Annotations by object id.
    """

    return {annotation.object_id: annotation for annotation in annotations}


def asset_peer(asset: Optional[ResearchAsset], asset_id: int) -> PeerRead:
    """
    An asset at the far end of an edge.
    """

    if asset is None:
        return PeerRead(kind='asset', id=asset_id, label=f'asset {asset_id}', missing=True)

    return PeerRead(kind='asset', id=asset.id, label=asset.value[:200], type=asset.asset_type)


def object_peer(kind: str, object_id: int, label: Optional[str]) -> PeerRead:
    """
    A finding or target at the far end of an edge.
    """

    return PeerRead(kind=kind, id=object_id, label=(label or f'{kind} {object_id}')[:200], missing=label is None)


def ids_of(rows: List[ResearchAsset]) -> List[int]:
    """
    Ids of some assets, in order.
    """

    return [row.id for row in rows]
