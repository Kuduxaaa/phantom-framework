"""
Lookups of the research objects annotations point at.

An annotation's `object_id` is a polymorphic reference, so the database
cannot check it. These queries answer, per kind, which ids are objects
of a workspace; the annotation services refuse any other id.
"""

from typing import Iterable, Set

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AnnotationKind, Finding, ProxyFlow, ResearchAsset, Target


def owned(kind: AnnotationKind) -> Select:
    """
    The ids of every object of one kind in a workspace, as a subquery.

    Args:
        kind: Object kind.

    Returns:
        A select of object ids.
    """

    if kind == AnnotationKind.FLOW:
        return select(ProxyFlow.id)

    if kind == AnnotationKind.TARGET:
        return select(Target.id)

    if kind == AnnotationKind.ASSET:
        return select(ResearchAsset.id)

    return select(Finding.id).join(Target, Finding.target_id == Target.id)


class AnnotationObjectRepository:
    """
    Existence checks across the annotatable models.

    Attributes:
        session: Database session of the current unit of work.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def existing(self, kind: AnnotationKind, ids: Iterable[int]) -> Set[int]:
        """
        The ids among the given ones that are objects of a workspace.

        Args:
            kind: Object kind.
            ids: Candidate ids.

        Returns:
            The ids that exist in the workspace.
        """

        candidates = sorted(set(ids))

        if not candidates:
            return set()

        query = owned(kind)
        column = query.selected_columns[0]
        result = await self.session.execute(query.where(column.in_(candidates)))

        return set(result.scalars().all())


def findings_of_target(target_id: int) -> Select:
    """
    The findings of one target, which deleting the target removes too.

    Args:
        target_id: Target primary key.

    Returns:
        A select of finding ids.
    """

    return select(Finding.id).where(Finding.target_id == target_id)
