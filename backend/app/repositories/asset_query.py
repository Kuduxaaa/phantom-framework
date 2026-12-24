"""
Filters, ordering and cursor of asset lists.

Lists are ordered by one column (last seen, first seen, value,
confidence or observation count) and then by id, and continue from a
cursor made of the last row's two values, so paging stays stable while
a sync adds assets.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, List, Optional, Tuple

from sqlalchemy import and_, exists, func, or_, select

from app.models import Annotation, AnnotationKind, AssetObservation, AssetRelation, ResearchAsset, annotation_tags


SORTS = {
    'last_seen':    (ResearchAsset.last_seen_at, True),
    'first_seen':   (ResearchAsset.first_seen_at, True),
    'value':        (ResearchAsset.value, False),
    'confidence':   (ResearchAsset.confidence, True),
    'observations': (ResearchAsset.observation_count, True),
}
"""
Sort name -> (column, descending).
"""


@dataclass
class AssetFilter:
    """
    What an asset list selects. Empty lists select everything.

    Attributes:
        types: Asset types.
        reviews: Review states.
        scopes: Scope states.
        tag_ids: Assets annotated with any of these tags.
        search: Case-insensitive text in the value or key.
        sources: Assets with an observation of any of these source kinds.
        seen_since: Last seen at or after this time.
        has_findings: Assets with (True) or without (False) a finding edge.
        active: Only assets whose evidence is present (True) or gone.
        bookmarked: Only bookmarked assets.
        host: Exact canonical host.
        ids: Only these assets.
    """

    types:        List[str] = field(default_factory=list)
    reviews:      List[str] = field(default_factory=list)
    scopes:       List[str] = field(default_factory=list)
    tag_ids:      List[int] = field(default_factory=list)
    search:       Optional[str] = None
    sources:      List[str] = field(default_factory=list)
    seen_since:   Optional[datetime] = None
    has_findings: Optional[bool] = None
    active:       Optional[bool] = None
    bookmarked:   Optional[bool] = None
    host:         Optional[str] = None
    ids:          List[int] = field(default_factory=list)


def annotated(*conditions: Any) -> Any:
    """
    EXISTS an annotation of the asset row matching the conditions.
    """

    return exists().where(
        Annotation.object_kind == AnnotationKind.ASSET,
        Annotation.object_id == ResearchAsset.id,
        *conditions,
    )


def like_pattern(text: str) -> str:
    """
    A LIKE pattern matching the text anywhere, wildcards escaped.
    """

    escaped = text.lower().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    return f'%{escaped}%'


def conditions(criteria: AssetFilter) -> List[Any]:
    """
    The WHERE clauses of a filter, without the cursor.
    """

    found: List[Any] = []

    for column, values in ((ResearchAsset.asset_type, criteria.types), (ResearchAsset.review, criteria.reviews), (ResearchAsset.scope, criteria.scopes), (ResearchAsset.id, criteria.ids)):
        if values:
            found.append(column.in_(values))

    if criteria.search:
        pattern = like_pattern(criteria.search)
        found.append(or_(func.lower(ResearchAsset.value).like(pattern, escape='\\'), ResearchAsset.key.like(pattern, escape='\\')))

    if criteria.tag_ids:
        found.append(annotated(Annotation.id.in_(select(annotation_tags.c.annotation_id).where(annotation_tags.c.tag_id.in_(criteria.tag_ids)))))

    if criteria.bookmarked:
        found.append(annotated(Annotation.bookmarked.is_(True)))

    if criteria.sources:
        found.append(exists().where(AssetObservation.asset_id == ResearchAsset.id, AssetObservation.source_kind.in_(criteria.sources)))

    if criteria.seen_since is not None:
        found.append(ResearchAsset.last_seen_at >= criteria.seen_since)

    if criteria.has_findings is not None:
        edge = exists().where(AssetRelation.source_asset_id == ResearchAsset.id, AssetRelation.peer_kind == 'finding')
        found.append(edge if criteria.has_findings else ~edge)

    if criteria.active is not None:
        found.append(ResearchAsset.active.is_(criteria.active))

    if criteria.host:
        found.append(ResearchAsset.host == criteria.host)

    return found


def ordering(sort: str) -> Tuple[Any, bool]:
    """
    (column, descending) of a sort name; unknown names sort by last seen.
    """

    return SORTS.get(sort, SORTS['last_seen'])


def after_cursor(sort: str, value: Any, last_id: int) -> Any:
    """
    The rows after a cursor in the sort's order.
    """

    column, descending = ordering(sort)

    if descending:
        return or_(column < value, and_(column == value, ResearchAsset.id < last_id))

    return or_(column > value, and_(column == value, ResearchAsset.id > last_id))


def order_by(sort: str) -> List[Any]:
    """
    ORDER BY expressions of a sort, id as the tiebreaker.
    """

    column, descending = ordering(sort)

    return [column.desc(), ResearchAsset.id.desc()] if descending else [column.asc(), ResearchAsset.id.asc()]
