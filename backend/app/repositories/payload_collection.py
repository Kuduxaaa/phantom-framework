"""
Payload collection queries.
"""

from dataclasses import dataclass
from typing import List, Literal, Optional

from sqlalchemy import String, cast, func, or_, select, update

from app.models import PayloadCollection
from app.repositories.base import BaseRepository


Archived = Literal['exclude', 'include', 'only']

Builtin = Literal['exclude', 'include', 'only']


def like_pattern(text: str) -> str:
    """
    A LIKE pattern matching the text literally anywhere.

    Args:
        text: Search text.

    Returns:
        Pattern with `%`, `_` and the escape character escaped.
    """

    escaped = text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    return f'%{escaped}%'


@dataclass
class CollectionFilter:
    """
    Criteria for listing collections.

    Attributes:
        search: Case-insensitive substring of the name or description.
        category: Exact category.
        tag: Collections carrying this tag.
        archived: Leave archived collections out, include them, or list
            only them.
        builtin: Leave built-in starter lists out (`exclude`, the
            default), include them (`include`) or list only them (`only`).
    """
    search:     Optional[str] = None
    category:   Optional[str] = None
    tag:        Optional[str] = None
    archived:   Archived = 'exclude'
    builtin:    Builtin = 'exclude'


class PayloadCollectionRepository(BaseRepository[PayloadCollection]):
    """
    Data access for payload collections.
    """

    model = PayloadCollection

    async def search(self, criteria: CollectionFilter) -> List[PayloadCollection]:
        """
        List the collections that match.

        Args:
            criteria: Filters.

        Returns:
            Collections by name.
        """

        query = select(PayloadCollection).order_by(
            func.lower(PayloadCollection.name),
            PayloadCollection.id,
        )

        if criteria.archived == 'exclude':
            query = query.where(PayloadCollection.archived_at.is_(None))

        elif criteria.archived == 'only':
            query = query.where(PayloadCollection.archived_at.is_not(None))

        if criteria.builtin == 'exclude':
            query = query.where(PayloadCollection.builtin_key.is_(None))

        elif criteria.builtin == 'only':
            query = query.where(PayloadCollection.builtin_key.is_not(None))

        if criteria.search:
            pattern = like_pattern(criteria.search.lower())

            query = query.where(or_(
                func.lower(PayloadCollection.name).like(pattern, escape='\\'),
                func.lower(func.coalesce(PayloadCollection.description, '')).like(pattern, escape='\\'),
            ))

        if criteria.category:
            query = query.where(PayloadCollection.category == criteria.category.lower())

        if criteria.tag:
            query = query.where(cast(PayloadCollection.tags, String).like(like_pattern(f'"{criteria.tag.lower()}"'), escape='\\'))

        return await self.all(query)

    async def name_taken(self, name: str, exclude_id: Optional[int] = None) -> bool:
        """
        Whether there is already a collection with this name.

        Args:
            name: Name to check, compared case-insensitively.
            exclude_id: Collection to ignore (the one being renamed).

        Returns:
            True if the name is in use.
        """

        conditions = [PayloadCollection.builtin_key.is_(None), func.lower(PayloadCollection.name) == name.lower()]

        if exclude_id is not None:
            conditions.append(PayloadCollection.id != exclude_id)

        return await self.count(*conditions) > 0

    async def count_own(self) -> int:
        """
        Number of collections besides the built-in ones.

        Returns:
            Collection count, archived ones included.
        """

        return await self.count(PayloadCollection.builtin_key.is_(None))

    async def adjust_totals(self, collection_id: int, items: int, size: int) -> None:
        """
        Add to a collection's item count and byte total and mark it
        modified, in one atomic UPDATE.

        Args:
            collection_id: Collection primary key.
            items: Change of the item count.
            size: Change of the byte total.
        """

        await self.session.execute(
            update(PayloadCollection)
            .where(PayloadCollection.id == collection_id)
            .values(
                item_count  = PayloadCollection.item_count + items,
                total_bytes = PayloadCollection.total_bytes + size,
                updated_at  = func.now(),
            )
            .execution_options(synchronize_session=False)
        )

    async def set_totals(self, collection_id: int, items: int, size: int) -> None:
        """
        Set a collection's item count and byte total and mark it modified.

        Args:
            collection_id: Collection primary key.
            items: Item count.
            size: Byte total.
        """

        await self.session.execute(
            update(PayloadCollection)
            .where(PayloadCollection.id == collection_id)
            .values(item_count=items, total_bytes=size, updated_at=func.now())
            .execution_options(synchronize_session=False)
        )
