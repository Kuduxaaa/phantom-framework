"""
Payload item queries.

Every query is bounded: pages are keyset range scans on
(collection_id, position, id), appends read only the last key, and bulk
changes run as single statements. Nothing loads a whole collection.
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from sqlalchemy import and_, bindparam, delete, func, insert, literal, or_, select, update

from app.models import PayloadItem, PayloadSource
from app.repositories.base import BaseRepository


ORDER = (PayloadItem.position, PayloadItem.id)

CHUNK = 500


def like_pattern(text: str) -> str:
    """
    A LIKE pattern matching the text literally anywhere, the `%`, `_` and
    escape character escaped.
    """

    escaped = text.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    return f'%{escaped}%'


def chunks(values: Sequence[Any], size: int = CHUNK) -> Iterable[Sequence[Any]]:
    """
    Split a sequence into slices small enough for one IN clause.

    Args:
        values: Values.
        size: Slice length.

    Yields:
        Consecutive slices.
    """

    for start in range(0, len(values), size):
        yield values[start:start + size]


def after_condition(position: int, identifier: int) -> Any:
    """
    Rows that come after (position, id) in collection order.

    Args:
        position: Ordering key of the last row seen.
        identifier: Id of the last row seen.

    Returns:
        SQL condition.
    """

    return or_(
        PayloadItem.position > position,
        and_(PayloadItem.position == position, PayloadItem.id > identifier),
    )


class PayloadItemRepository(BaseRepository[PayloadItem]):
    """
    Data access for payload items.
    """

    model = PayloadItem

    async def page(
        self,
        collection_id: int,
        after:         Optional[Tuple[int, int]],
        limit:         int,
        search:        Optional[str] = None,
    ) -> List[PayloadItem]:
        """
        One page of a collection in order.

        Args:
            collection_id: Collection primary key.
            after: (position, id) of the last item already seen.
            limit: Page size.
            search: Case-insensitive substring of the value to match.

        Returns:
            Items after the cursor.
        """

        query = select(PayloadItem).where(PayloadItem.collection_id == collection_id).order_by(*ORDER).limit(limit)

        if search:
            query = query.where(func.lower(PayloadItem.value).like(like_pattern(search.lower()), escape='\\'))

        if after is not None:
            query = query.where(after_condition(*after))

        return await self.all(query)

    async def value_page(
        self,
        collection_id: int,
        after:         Optional[Tuple[int, int]],
        limit:         int,
    ) -> List[Tuple[int, int, str]]:
        """
        One page of a collection's values only, for scans over large sets.

        Args:
            collection_id: Collection primary key.
            after: (position, id) of the last item already seen.
            limit: Page size.

        Returns:
            (position, id, value) rows in order.
        """

        query = (
            select(PayloadItem.position, PayloadItem.id, PayloadItem.value)
            .where(PayloadItem.collection_id == collection_id)
            .order_by(*ORDER)
            .limit(limit)
        )

        if after is not None:
            query = query.where(after_condition(*after))

        result = await self.session.execute(query)

        return [(int(row[0]), int(row[1]), row[2]) for row in result.all()]

    async def sourced_page(
        self,
        collection_id: int,
        after:         Optional[Tuple[int, int]],
        offset:        int,
        limit:         int,
    ) -> List[Tuple[int, int, str, bool]]:
        """
        One page of values with whether each was lifted from captured
        traffic, for an attack reading a collection in order.

        Args:
            collection_id: Collection primary key.
            after: (position, id) of the last item already seen; when None,
                the page starts `offset` items into the collection.
            offset: Items to skip when there is no cursor (a resumed
                attack seeking its place once).
            limit: Page size.

        Returns:
            (position, id, value, captured) rows in order.
        """

        query = (
            select(PayloadItem.position, PayloadItem.id, PayloadItem.value, PayloadItem.source)
            .where(PayloadItem.collection_id == collection_id)
            .order_by(*ORDER)
            .limit(limit)
        )

        if after is not None:
            query = query.where(after_condition(*after))

        elif offset:
            query = query.offset(offset)

        result = await self.session.execute(query)

        return [(int(row[0]), int(row[1]), row[2], row[3] == PayloadSource.FLOW) for row in result.all()]

    async def last_position(self, collection_id: int) -> int:
        """
        The highest ordering key in a collection.

        Args:
            collection_id: Collection primary key.

        Returns:
            The key, or 0 for an empty collection.
        """

        result = await self.session.execute(
            select(func.max(PayloadItem.position)).where(PayloadItem.collection_id == collection_id)
        )

        return int(result.scalar_one_or_none() or 0)

    async def previous_position(self, collection_id: int, item: PayloadItem) -> int:
        """
        The ordering key just before an item.

        Args:
            collection_id: Collection primary key.
            item: Item in the collection.

        Returns:
            The previous key, or 0 when the item is first.
        """

        result = await self.session.execute(
            select(func.max(PayloadItem.position)).where(
                PayloadItem.collection_id == collection_id,
                PayloadItem.position < item.position,
            )
        )

        return int(result.scalar_one_or_none() or 0)

    async def shift(self, collection_id: int, from_position: int, delta: int) -> None:
        """
        Move every item at or after a key further down by `delta`.

        Args:
            collection_id: Collection primary key.
            from_position: First key to move.
            delta: Distance to move.
        """

        await self.session.execute(
            update(PayloadItem)
            .where(PayloadItem.collection_id == collection_id, PayloadItem.position >= from_position)
            .values(position=PayloadItem.position + delta)
            .execution_options(synchronize_session=False)
        )

    async def insert_many(self, rows: List[Dict[str, Any]]) -> None:
        """
        Insert prepared item rows with one executemany.

        Args:
            rows: Column values of each item.
        """

        if rows:
            await self.session.execute(insert(PayloadItem), rows)

    async def in_collection(self, collection_id: int, ids: Sequence[int]) -> List[PayloadItem]:
        """
        The items of a collection among the given ids.

        Args:
            collection_id: Collection primary key.
            ids: Item ids.

        Returns:
            Matching items in collection order; ids of other collections
            are ignored.
        """

        found: List[PayloadItem] = []

        for part in chunks(list(ids)):
            found += await self.all(
                select(PayloadItem).where(PayloadItem.collection_id == collection_id, PayloadItem.id.in_(part))
            )

        return sorted(found, key=lambda item: (item.position, item.id))

    async def ids_in_range(self, collection_id: int, start: int, end: int) -> List[int]:
        """
        Ids of the items at indexes start (inclusive) to end (exclusive).

        Args:
            collection_id: Collection primary key.
            start: First index.
            end: Index after the last.

        Returns:
            Item ids in order.
        """

        result = await self.session.execute(
            select(PayloadItem.id)
            .where(PayloadItem.collection_id == collection_id)
            .order_by(*ORDER)
            .offset(start)
            .limit(max(end - start, 0))
        )

        return [int(identifier) for identifier in result.scalars().all()]

    async def totals(self, collection_id: int, ids: Optional[Sequence[int]] = None) -> Tuple[int, int]:
        """
        Item count and byte total of a collection, or of some of its items.

        Args:
            collection_id: Collection primary key.
            ids: Restrict to these item ids.

        Returns:
            (count, bytes).
        """

        base = select(func.count(PayloadItem.id), func.coalesce(func.sum(PayloadItem.size), literal(0)))

        if ids is None:
            row = (await self.session.execute(base.where(PayloadItem.collection_id == collection_id))).one()

            return int(row[0]), int(row[1])

        count = size = 0

        for part in chunks(list(ids)):
            row = (await self.session.execute(
                base.where(PayloadItem.collection_id == collection_id, PayloadItem.id.in_(part))
            )).one()

            count += int(row[0])
            size += int(row[1])

        return count, size

    async def delete_ids(self, collection_id: int, ids: Sequence[int]) -> None:
        """
        Delete items of a collection by id.

        Args:
            collection_id: Collection primary key.
            ids: Item ids; ids of other collections are ignored.
        """

        for part in chunks(list(ids)):
            await self.session.execute(
                delete(PayloadItem).where(PayloadItem.collection_id == collection_id, PayloadItem.id.in_(part))
            )

    async def clear(self, collection_id: int) -> None:
        """
        Delete every item of a collection.

        Args:
            collection_id: Collection primary key.
        """

        await self.session.execute(delete(PayloadItem).where(PayloadItem.collection_id == collection_id))

    async def set_values(self, changes: List[Dict[str, Any]]) -> None:
        """
        Change the values of items with one executemany.

        Args:
            changes: Entries of {item_id, value, size}.
        """

        if not changes:
            return

        statement = (
            update(PayloadItem.__table__)
            .where(PayloadItem.__table__.c.id == bindparam('item_id'))
            .values(value=bindparam('new_value'), size=bindparam('new_size'), updated_at=func.now())
        )

        await self.session.execute(statement, [
            {'item_id': change['item_id'], 'new_value': change['value'], 'new_size': change['size']}
            for change in changes
        ])

    async def copy(self, source_id: int, target_id: int) -> None:
        """
        Copy every item of one collection into another, in order and with
        its provenance, with a single INSERT ... SELECT.

        Args:
            source_id: Collection to copy from.
            target_id: Collection to copy into (empty).
        """

        columns = ('position', 'value', 'size', 'source', 'source_ref', 'source_vault_id', 'source_flow_id', 'source_part', 'actor')
        table = PayloadItem.__table__

        selection = select(
            literal(target_id).label('collection_id'),
            *(table.c[name] for name in columns),
        ).where(table.c.collection_id == source_id)

        await self.session.execute(insert(table).from_select(['collection_id', *columns], selection))
