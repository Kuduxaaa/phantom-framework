"""
Annotation queries.
"""

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Union

from sqlalchemy import Select, delete, exists, select

from app.models import Annotation, AnnotationKind, annotation_tags
from app.repositories.base import BaseRepository


ObjectIds = Union[Iterable[int], Select]


@dataclass
class AnnotationFilter:
    """
    Criteria for listing a workspace's annotations.

    Attributes:
        kind: Only annotations of this object kind.
        ids: Only these object ids (needs `kind`).
        tag_ids: Annotations carrying any of these tags.
        bookmarked: Only bookmarked (True) or not bookmarked (False).
        before_id: Annotations with a smaller id (cursor).
        limit: Page size.
    """

    kind:       Optional[AnnotationKind] = None
    ids:        Sequence[int] = ()
    tag_ids:    Sequence[int] = ()
    bookmarked: Optional[bool] = None
    before_id:  Optional[int] = None
    limit:      int = 500


class AnnotationRepository(BaseRepository[Annotation]):
    """
    Data access for annotations and their tag links.
    """

    model = Annotation

    async def search(self, criteria: AnnotationFilter) -> List[Annotation]:
        """
        A workspace's annotations, newest first.

        Args:
            criteria: Filters and cursor.

        Returns:
            One page of annotations with their tags loaded.
        """

        query = (
            select(Annotation)
            .order_by(Annotation.id.desc())
            .limit(criteria.limit)
        )

        if criteria.kind is not None:
            query = query.where(Annotation.object_kind == criteria.kind)

        if criteria.ids:
            query = query.where(Annotation.object_id.in_(sorted(set(criteria.ids))))

        if criteria.tag_ids:
            query = query.where(exists(
                select(annotation_tags.c.annotation_id).where(
                    annotation_tags.c.annotation_id == Annotation.id,
                    annotation_tags.c.tag_id.in_(sorted(set(criteria.tag_ids))),
                )
            ))

        if criteria.bookmarked is not None:
            query = query.where(Annotation.bookmarked.is_(criteria.bookmarked))

        if criteria.before_id is not None:
            query = query.where(Annotation.id < criteria.before_id)

        return await self.all(query)

    async def for_objects(self, kind: AnnotationKind, ids: Iterable[int]) -> List[Annotation]:
        """
        The annotations of some objects.

        Args:
            kind: Object kind.
            ids: Object ids.

        Returns:
            Existing annotations with their tags loaded, read fresh even
            when already in the session; objects without one are missing.
        """

        candidates = sorted(set(ids))

        if not candidates:
            return []

        query = (
            select(Annotation)
            .where(
                Annotation.object_kind == kind,
                Annotation.object_id.in_(candidates),
            )
            .execution_options(populate_existing=True)
        )

        return await self.all(query)

    async def delete_ids(self, annotation_ids: Iterable[int]) -> None:
        """
        Delete annotations by id with one statement; their tag links go
        with them (ON DELETE CASCADE).

        Args:
            annotation_ids: Annotation primary keys.
        """

        candidates = sorted(set(annotation_ids))

        if candidates:
            await self.session.execute(delete(Annotation).where(Annotation.id.in_(candidates)))

    async def ids_with_tag(self, tag_id: int) -> List[int]:
        """
        The annotations that carry a tag.

        Args:
            tag_id: Tag primary key.

        Returns:
            Annotation ids.
        """

        result = await self.session.execute(
            select(annotation_tags.c.annotation_id).where(annotation_tags.c.tag_id == tag_id)
        )

        return list(result.scalars().all())

    async def delete_empty(self, annotation_ids: Iterable[int]) -> int:
        """
        Delete the given annotations that no longer carry anything.

        Args:
            annotation_ids: Candidates, e.g. those that just lost a tag.

        Returns:
            Number of deleted annotations.
        """

        candidates = sorted(set(annotation_ids))

        if not candidates:
            return 0

        linked = exists(select(annotation_tags.c.annotation_id).where(annotation_tags.c.annotation_id == Annotation.id))

        result = await self.session.execute(
            delete(Annotation).where(
                Annotation.id.in_(candidates),
                Annotation.bookmarked.is_(False),
                Annotation.note.is_(None),
                ~linked,
            )
        )

        return int(result.rowcount or 0)

    async def forget(self, kind: AnnotationKind, object_ids: ObjectIds) -> int:
        """
        Delete the annotations of objects that are being deleted.

        Runs in the caller's transaction, before or with the object delete.
        Tag links go with them (ON DELETE CASCADE).

        Args:
            kind: Object kind.
            object_ids: Object ids, or a select of them.

        Returns:
            Number of deleted annotations.
        """

        ids = object_ids if isinstance(object_ids, Select) else sorted(set(object_ids))

        result = await self.session.execute(
            delete(Annotation).where(Annotation.object_kind == kind, Annotation.object_id.in_(ids))
        )

        return int(result.rowcount or 0)

    async def forget_kind(self, kind: AnnotationKind) -> int:
        """
        Delete every annotation of one kind in a workspace, e.g. when its whole
        history is cleared.

        Args:
            kind: Object kind.

        Returns:
            Number of deleted annotations.
        """

        result = await self.session.execute(
            delete(Annotation).where(Annotation.object_kind == kind)
        )

        return int(result.rowcount or 0)
