"""
Explicit transformation of stored payload items: trim whitespace, drop
empty values and remove duplicates.
"""

from typing import Any, Dict, List, Set

from app.core.payloads import TransformOptions, decide
from app.models import PayloadCollection, PayloadItem
from app.schemas.payloads import ItemChange, NormalizeRequest
from app.services.payloads.access import PayloadAccess
from app.services.payloads.selection import selected_ids


SCAN_PAGE = 1_000


class PayloadNormalizeService(PayloadAccess):
    """
    Transform the items of a collection in place, on request only.
    """

    async def normalize(self, collection_id: int, payload: NormalizeRequest) -> ItemChange:
        """
        Apply the options page by page, keeping the order of what remains.

        Duplicates are judged in collection order, so the first occurrence
        stays. With a selection, only selected items are changed or
        removed, and only against each other.

        Args:
            collection_id: Collection primary key.
            payload: Transformations and optional selection.

        Returns:
            Number of items changed or removed, and the collection.
        """

        collection = await self.writable(collection_id)
        options = TransformOptions(trim=payload.trim, drop_empty=payload.drop_empty, dedupe=payload.dedupe)
        selection = payload.selection
        selected = None if selection is None or selection.all else set(await selected_ids(self.items, collection, selection))
        seen: Set[bytes] = set()
        affected = 0
        after = None

        while True:
            rows = await self.items.page(collection.id, after, SCAN_PAGE)

            if not rows:
                break

            after = (rows[-1].position, rows[-1].id)
            targets = [item for item in rows if selected is None or item.id in selected]
            affected += await self._normalize_page(collection, targets, options, seen)

        count, size = await self.items.totals(collection.id)

        await self.collections.set_totals(collection.id, count, size)
        await self.commit()

        result = await self.reload(collection)
        await self.items_changed('normalized', result, affected)

        return ItemChange(affected=affected, collection=result)

    async def _normalize_page(
        self,
        collection: PayloadCollection,
        targets:    List[PayloadItem],
        options:    TransformOptions,
        seen:       Set[bytes],
    ) -> int:
        """
        Apply the options to one page of items.

        Returns:
            Number of items changed or removed.
        """

        removals: List[int] = []
        changes: List[Dict[str, Any]] = []

        for item in targets:
            decision = decide(item.value, options, seen)

            if decision.value is None:
                removals.append(item.id)

            elif decision.value != item.value:
                changes.append({'item_id': item.id, 'value': decision.value, 'size': len(decision.value.encode('utf-8'))})

        await self.items.delete_ids(collection.id, removals)
        await self.items.set_values(changes)

        return len(removals) + len(changes)
