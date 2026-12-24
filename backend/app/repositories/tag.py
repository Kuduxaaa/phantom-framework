"""
Tag queries.
"""

from typing import Dict, Iterable, List, Optional, Set

from sqlalchemy import func, select

from app.models import Tag, annotation_tags
from app.repositories.base import BaseRepository


class TagRepository(BaseRepository[Tag]):
    """
    Data access for workspace tags.
    """

    model = Tag

    async def list_all(self) -> List[Tag]:
        """
        A workspace's tags by name.

        Returns:
            Tags.
        """

        return await self.list(order_by=(func.lower(Tag.name), Tag.id))

    async def usage(self, tag_ids: Iterable[int]) -> Dict[int, int]:
        """
        How many annotations carry each tag.

        Args:
            tag_ids: Tag primary keys.

        Returns:
            Counts by tag id; unused tags are missing.
        """

        ids = sorted(set(tag_ids))

        if not ids:
            return {}

        result = await self.session.execute(
            select(annotation_tags.c.tag_id, func.count())
            .where(annotation_tags.c.tag_id.in_(ids))
            .group_by(annotation_tags.c.tag_id)
        )

        return {tag_id: int(count) for tag_id, count in result.all()}

    async def of_workspace(self, tag_ids: Iterable[int]) -> List[Tag]:
        """
        The tags among the given ids that belong to a workspace.

        Args:
            tag_ids: Candidate tag ids.

        Returns:
            Matching tags, by id.
        """

        ids = sorted(set(tag_ids))

        if not ids:
            return []

        return await self.list(Tag.id.in_(ids), order_by=(Tag.id,))

    async def ids_of_workspace(self, tag_ids: Iterable[int]) -> Set[int]:
        """
        The ids among the given ones that are tags of a workspace.
        """

        return {tag.id for tag in await self.of_workspace(tag_ids)}

    async def name_taken(self, name: str, exclude_id: Optional[int] = None) -> bool:
        """
        Whether a workspace already has a tag of this name (case-insensitive).

        Args:
            name: Candidate name.
            exclude_id: Tag being renamed.

        Returns:
            True when another tag uses the name.
        """

        conditions = [func.lower(Tag.name) == name.lower()]

        if exclude_id is not None:
            conditions.append(Tag.id != exclude_id)

        return await self.count(*conditions) > 0

    async def count_all(self) -> int:
        """
        Number of tags of a workspace.
        """

        return await self.count()
