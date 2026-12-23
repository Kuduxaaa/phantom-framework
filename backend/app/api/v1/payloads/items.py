"""
Payload item endpoints: page, append, edit, delete and normalise.
"""

from typing import Any, Optional

from fastapi import APIRouter, Query, status

from app.api.deps import Payloads
from app.core.payloads.limits import MAX_PAGE_SIZE
from app.schemas.payloads import (
    ItemAppend,
    ItemBatchEdit,
    ItemChange,
    ItemPage,
    ItemRead,
    ItemSelection,
    ItemUpdate,
    NormalizeRequest,
)


def add_routes(router: APIRouter, Scope: Any) -> None:
    """
    Register the item routes on one route tree.

    Args:
        router: Router of the tree.
        Scope: Annotated scope dependency of the tree.
    """

    base = '/collections/{collection_id}/items'

    @router.get(base, response_model=ItemPage)
    async def list_items(
        scope:         Scope,
        collection_id: int,
        payloads:      Payloads,
        cursor:        Optional[str] = Query(default=None, max_length=128),
        limit:         int = Query(default=200, ge=1, le=MAX_PAGE_SIZE),
        search:        Optional[str] = Query(default=None, max_length=255),
    ) -> ItemPage:
        """
        One page of items in order; pass `next_cursor` back as `cursor`.
        With `search`, only items whose value contains it (ignoring case).
        """

        return await payloads.items.page(scope, collection_id, cursor, limit, search)

    @router.post(base, response_model=ItemChange, status_code=status.HTTP_201_CREATED)
    async def append_items(scope: Scope, collection_id: int, payload: ItemAppend, payloads: Payloads) -> ItemChange:
        """
        Add values exactly as given, with their provenance.
        """

        return await payloads.items.append(scope, collection_id, payload)

    @router.patch(base, response_model=ItemChange)
    async def edit_items(scope: Scope, collection_id: int, payload: ItemBatchEdit, payloads: Payloads) -> ItemChange:
        """
        Change many items' values at once.
        """

        return await payloads.items.edit(scope, collection_id, payload)

    @router.post(f'{base}/delete', response_model=ItemChange)
    async def delete_items(scope: Scope, collection_id: int, payload: ItemSelection, payloads: Payloads) -> ItemChange:
        """
        Delete the selected items (ids, index ranges or all).
        """

        return await payloads.items.delete(scope, collection_id, payload)

    @router.post(f'{base}/normalize', response_model=ItemChange)
    async def normalize_items(scope: Scope, collection_id: int, payload: NormalizeRequest, payloads: Payloads) -> ItemChange:
        """
        Trim, drop empty values or remove duplicates in stored items.
        """

        return await payloads.normalizer.normalize(scope, collection_id, payload)

    @router.patch(base + '/{item_id}', response_model=ItemRead)
    async def update_item(scope: Scope, collection_id: int, item_id: int, payload: ItemUpdate, payloads: Payloads) -> ItemRead:
        """
        Change one item's value.
        """

        return await payloads.items.update(scope, collection_id, item_id, payload.value)

    @router.delete(base + '/{item_id}', status_code=status.HTTP_204_NO_CONTENT)
    async def delete_item(scope: Scope, collection_id: int, item_id: int, payloads: Payloads) -> None:
        """
        Delete one item.
        """

        await payloads.items.get(scope, collection_id, item_id)
        await payloads.items.delete(scope, collection_id, ItemSelection(ids=[item_id]))
