"""
Store new payload values in order.

Shared by appends, selections and imports: values are checked against
the limits, given ordering keys at the end of the collection or between
two items, inserted in batches, and the collection's totals are adjusted
in the same transaction.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.payloads.limits import MAX_ITEM_LENGTH, MAX_ITEMS_PER_COLLECTION, POSITION_GAP
from app.models import PayloadActor, PayloadCollection, PayloadSource
from app.repositories import PayloadCollectionRepository, PayloadItemRepository


INSERT_BATCH = 5_000


@dataclass(frozen=True)
class Provenance:
    """
    Where new items come from and who adds them.

    Attributes:
        source: Kind of source.
        actor: User or agent.
        ref: File name of an import.
        flow_id: Source flow.
        part: Part of the flow the text was selected in.
    """

    source:   PayloadSource
    actor:    PayloadActor
    ref:      Optional[str] = None
    flow_id:  Optional[int] = None
    part:     Optional[str] = None


def encoded_size(value: str, index: int) -> int:
    """
    Check one value against the item limits and measure it.

    Args:
        value: Payload value.
        index: Index of the value in its batch, for error details.

    Returns:
        Length in UTF-8 bytes.

    Raises:
        InvalidValueError: The value is too long or is not encodable text.
    """

    if len(value) > MAX_ITEM_LENGTH:
        raise InvalidValueError(
            f'Item {index} is longer than {MAX_ITEM_LENGTH:,} characters',
            details = {'index': index, 'length': len(value), 'limit': MAX_ITEM_LENGTH},
        )

    try:
        return len(value.encode('utf-8'))

    except UnicodeEncodeError:
        raise InvalidValueError(f'Item {index} is not valid Unicode text', details={'index': index})


def check_capacity(collection: PayloadCollection, adding: int) -> None:
    """
    Refuse a change that would exceed the item limit.

    Args:
        collection: Target collection.
        adding: Number of new items.

    Raises:
        InvalidValueError: The collection would hold too many items.
    """

    if (collection.item_count or 0) + adding > MAX_ITEMS_PER_COLLECTION:
        raise InvalidValueError(
            f'A collection holds at most {MAX_ITEMS_PER_COLLECTION:,} items',
            details = {'limit': MAX_ITEMS_PER_COLLECTION, 'item_count': collection.item_count, 'adding': adding},
        )


class ItemWriter:
    """
    Adds values to one collection.

    Attributes:
        collections: Collection repository of the unit of work.
        items: Item repository of the unit of work.
    """

    def __init__(self, collections: PayloadCollectionRepository, items: PayloadItemRepository):
        self.collections = collections
        self.items = items

    async def positions(self, collection: PayloadCollection, count: int, before_id: Optional[int]) -> List[int]:
        """
        Ordering keys for `count` new items.

        At the end, keys continue after the last one with a fixed gap.
        Before an item, keys are spread over the space between it and its
        predecessor; when that space is too small, the item and everything
        after it move down first (one UPDATE), so earlier keys never change.

        Args:
            collection: Target collection.
            count: Number of new items.
            before_id: Insert before this item, or None to append.

        Returns:
            Increasing keys.

        Raises:
            NotFoundError: `before_id` is not an item of the collection.
        """

        if before_id is None:
            last = await self.items.last_position(collection.id)

            return [last + POSITION_GAP * (offset + 1) for offset in range(count)]

        anchor = await self.items.get(before_id)

        if anchor is None or anchor.collection_id != collection.id:
            raise NotFoundError('Payload item', before_id)

        previous = await self.items.previous_position(collection.id, anchor)
        following = anchor.position

        if following - previous <= count:
            shift = POSITION_GAP * (count + 1)

            await self.items.shift(collection.id, following, shift)
            following += shift

        step = (following - previous) // (count + 1)

        return [previous + step * (offset + 1) for offset in range(count)]

    async def add(
        self,
        collection: PayloadCollection,
        values:     List[str],
        origin:     Provenance,
        before_id:  Optional[int] = None,
    ) -> int:
        """
        Store values in order.

        Args:
            collection: Target collection (writable, in scope).
            values: Values exactly as they will be stored.
            origin: Provenance recorded on every item.
            before_id: Insert before this item, or None to append.

        Returns:
            Number of items added.

        Raises:
            InvalidValueError: A limit would be exceeded.
        """

        if not values:
            return 0

        check_capacity(collection, len(values))

        sizes = [encoded_size(value, index) for index, value in enumerate(values)]
        positions = await self.positions(collection, len(values), before_id)

        common: Dict[str, Any] = {
            'collection_id':   collection.id,
            'source':          origin.source,
            'source_ref':      origin.ref,
            'source_flow_id':  origin.flow_id,
            'source_part':     origin.part,
            'actor':           origin.actor,
        }

        for start in range(0, len(values), INSERT_BATCH):
            await self.items.insert_many([
                {**common, 'position': positions[index], 'value': values[index], 'size': sizes[index]}
                for index in range(start, min(start + INSERT_BATCH, len(values)))
            ])

        await self.collections.adjust_totals(collection.id, len(values), sum(sizes))

        return len(values)
