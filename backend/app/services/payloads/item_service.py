"""
Payload item use cases: page, append (including "Add to payloads" from a
captured message), edit and bulk delete.
"""

from typing import Dict, Optional

from app.core.agents import Action
from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.payloads import Cursor
from app.models import PayloadItem, PayloadSource
from app.repositories import ProxyFlowRepository
from app.schemas.payloads import (
    ItemAppend,
    ItemBatchEdit,
    ItemChange,
    ItemPage,
    ItemRead,
    ItemSelection,
    ItemSourceRead,
)
from app.services.payloads.access import PayloadAccess, PayloadScope, current_actor
from app.services.payloads.selection import selected_ids
from app.services.payloads.writer import ItemWriter, Provenance, encoded_size


def item_read(item: PayloadItem) -> ItemRead:
    """
    API representation of an item.

    Args:
        item: Item entity.

    Returns:
        ItemRead.
    """

    return ItemRead(
        id            = item.id,
        collection_id = item.collection_id,
        position      = item.position,
        value         = item.value,
        size          = item.size,
        actor         = item.actor,
        created_at    = item.created_at,
        updated_at    = item.updated_at,
        source        = ItemSourceRead(
            kind     = item.source,
            ref      = item.source_ref,
            vault_id = item.source_vault_id,
            flow_id  = item.source_flow_id,
            part     = item.source_part,
        ),
    )


class PayloadItemService(PayloadAccess):
    """
    Read and change the items of a collection.
    """

    @property
    def writer(self) -> ItemWriter:
        """
        Value writer bound to this unit of work.
        """

        return ItemWriter(self.collections, self.items)

    async def page(self, scope: PayloadScope, collection_id: int, cursor: Optional[str], limit: int, search: Optional[str] = None) -> ItemPage:
        """
        One page of a collection in order.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            cursor: `next_cursor` of the previous page, or None.
            limit: Page size.
            search: Case-insensitive substring of the value to match.

        Returns:
            The page.
        """

        collection = await self.collection(scope, collection_id)
        start = Cursor.decode(cursor) if cursor else None
        after = (start.position, start.id) if start else None
        rows = await self.items.page(collection.id, after, limit + 1, search or None)
        index = start.index if start else 0
        shown = rows[:limit]
        following = None

        if len(rows) > limit:
            last = shown[-1]
            following = Cursor(last.position, last.id, index + len(shown)).encode()

        return ItemPage(
            collection_id = collection.id,
            item_count    = collection.item_count or 0,
            start         = index,
            items         = [item_read(item) for item in shown],
            next_cursor   = following,
        )

    async def get(self, scope: PayloadScope, collection_id: int, item_id: int) -> PayloadItem:
        """
        Fetch one item of a reachable collection.

        Raises:
            NotFoundError: The item is not in that collection.
        """

        collection = await self.collection(scope, collection_id)
        item = await self.items.get(item_id)

        if item is None or item.collection_id != collection.id:
            raise NotFoundError('Payload item', item_id)

        return item

    async def append(self, scope: PayloadScope, collection_id: int, payload: ItemAppend) -> ItemChange:
        """
        Add values exactly as given, at the end or before an item.

        A flow source must name a flow of the route's vault; its vault,
        flow and part are recorded on every item.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            payload: Values, provenance and position.

        Returns:
            Number of items added and the collection.
        """

        collection = await self.writable(scope, collection_id, Action.CREATE)
        origin = await self._provenance(scope, payload)
        added = await self.writer.add(collection, payload.values, origin, payload.before_id)

        await self.commit()

        result = await self.reload(collection)
        await self.items_changed('appended', result, added, source=origin.source.value)

        return ItemChange(affected=added, collection=result)

    async def update(self, scope: PayloadScope, collection_id: int, item_id: int, value: str) -> ItemRead:
        """
        Change one item's value; its provenance is kept.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            item_id: Item primary key.
            value: New value, stored exactly.

        Returns:
            The item.
        """

        await self.edit(scope, collection_id, ItemBatchEdit.model_validate({'items': [{'id': item_id, 'value': value}]}))

        item = await self.get(scope, collection_id, item_id)
        await self.session.refresh(item)

        return item_read(item)

    async def edit(self, scope: PayloadScope, collection_id: int, payload: ItemBatchEdit) -> ItemChange:
        """
        Change many items' values at once; all or nothing.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            payload: Item ids and their new values.

        Returns:
            Number of items changed and the collection.

        Raises:
            NotFoundError: An id is not an item of the collection.
        """

        collection = await self.writable(scope, collection_id, Action.UPDATE)
        wanted: Dict[int, str] = {edit.id: edit.value for edit in payload.items}
        found = {item.id: item for item in await self.items.in_collection(collection.id, list(wanted))}
        missing = [identifier for identifier in wanted if identifier not in found]

        if missing:
            raise NotFoundError('Payload item', missing[0])

        changes = [
            {'item_id': identifier, 'value': value, 'size': encoded_size(value, index)}
            for index, (identifier, value) in enumerate(wanted.items())
        ]

        delta = sum(change['size'] for change in changes) - sum(found[change['item_id']].size for change in changes)

        await self.items.set_values(changes)
        await self.collections.adjust_totals(collection.id, 0, delta)
        await self.commit()

        result = await self.reload(collection)
        await self.items_changed('updated', result, len(changes))

        return ItemChange(affected=len(changes), collection=result)

    async def delete(self, scope: PayloadScope, collection_id: int, selection: ItemSelection) -> ItemChange:
        """
        Delete the selected items.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            selection: Ids, index ranges, or all.

        Returns:
            Number of items deleted and the collection.
        """

        collection = await self.writable(scope, collection_id, Action.DELETE)

        if selection.all:
            removed = collection.item_count or 0

            await self.items.clear(collection.id)
            await self.collections.set_totals(collection.id, 0, 0)

        else:
            ids = await selected_ids(self.items, collection, selection)
            removed, size = await self.items.totals(collection.id, ids)

            await self.items.delete_ids(collection.id, ids)
            await self.collections.adjust_totals(collection.id, -removed, -size)

        await self.commit()

        result = await self.reload(collection)
        await self.items_changed('deleted', result, removed)

        return ItemChange(affected=removed, collection=result)

    async def _provenance(self, scope: PayloadScope, payload: ItemAppend) -> Provenance:
        """
        Provenance of appended values, with a flow source checked against
        the scope's vault.

        Raises:
            InvalidValueError: A flow source outside a vault route.
            NotFoundError: The flow is not in the route's vault.
        """

        source = payload.source
        actor = current_actor()

        if source.kind != 'flow':
            return Provenance(source=PayloadSource(source.kind), actor=actor)

        if scope.vault_id is None:
            raise InvalidValueError(
                'Adding a selection from a flow needs the workspace: use the workspace\'s payload routes',
                details = {'field': 'source'},
            )

        flow = await ProxyFlowRepository(self.session).get(source.id)

        if flow is None or flow.vault_id != scope.vault_id:
            raise NotFoundError('Flow', source.id)

        return Provenance(
            source   = PayloadSource.FLOW,
            actor    = actor,
            vault_id = scope.vault_id,
            flow_id  = flow.id,
            part     = source.part,
        )
