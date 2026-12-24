"""
What table rows show of their annotations: bookmark and tag ids, for a
whole page of objects in one query.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Annotation, AnnotationKind, annotation_tags


@dataclass(frozen=True)
class AnnotationMark:
    """
    What a table row shows of an object's annotation.

    Attributes:
        bookmarked: The star.
        tag_ids: Tag ids, ascending.
    """

    bookmarked: bool = False
    tag_ids:    List[int] = field(default_factory=list)


class AnnotationMarkRepository:
    """
    Batched mark reads, so a page of rows never costs a query per row.

    Attributes:
        session: Database session of the current unit of work.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def marks(self, kind: AnnotationKind, ids: Iterable[int]) -> Dict[int, AnnotationMark]:
        """
        Bookmark and tags of many objects in one query.

        Args:
            kind: Object kind.
            ids: Object ids, e.g. one page of history.

        Returns:
            Marks by object id; objects without an annotation are missing.
        """

        candidates = sorted(set(ids))

        if not candidates:
            return {}

        query = (
            select(Annotation.object_id, Annotation.bookmarked, annotation_tags.c.tag_id)
            .outerjoin(annotation_tags, annotation_tags.c.annotation_id == Annotation.id)
            .where(
                Annotation.object_kind == kind,
                Annotation.object_id.in_(candidates),
            )
            .order_by(Annotation.object_id, annotation_tags.c.tag_id)
        )

        found: Dict[int, AnnotationMark] = {}

        for object_id, bookmarked, tag_id in (await self.session.execute(query)).all():
            mark = found.setdefault(object_id, AnnotationMark(bool(bookmarked), []))

            if tag_id is not None:
                mark.tag_ids.append(tag_id)

        return found
