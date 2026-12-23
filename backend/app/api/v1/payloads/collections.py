"""
Payload collection endpoints: list, create, read, rename, duplicate,
archive, restore and delete.
"""

from typing import Any, List, Optional

from fastapi import APIRouter, Query, status

from app.api.deps import Payloads
from app.core.payloads.limits import MAX_CATEGORY_LENGTH, MAX_TAG_LENGTH
from app.repositories import CollectionFilter
from app.repositories.payload_collection import Archived, Builtin, Visibility
from app.schemas.payloads import CategoryList, CollectionCreate, CollectionDuplicate, CollectionRead, CollectionUpdate


def add_routes(router: APIRouter, Scope: Any) -> None:
    """
    Register the collection routes on one route tree.

    Args:
        router: Router of the tree.
        Scope: Annotated scope dependency of the tree.
    """

    @router.get('/collections', response_model=List[CollectionRead])
    async def list_collections(
        scope:      Scope,
        payloads:   Payloads,
        visibility: Visibility = 'all',
        search:     Optional[str] = Query(default=None, max_length=255),
        category:   Optional[str] = Query(default=None, max_length=MAX_CATEGORY_LENGTH),
        tag:        Optional[str] = Query(default=None, max_length=MAX_TAG_LENGTH),
        archived:   Archived = 'exclude',
        builtin:    Builtin = 'exclude',
    ) -> List[CollectionRead]:
        """
        List reachable collections, the vault's own first. Built-in starter
        lists are left out unless `builtin` is `include` or `only`.
        """

        criteria = CollectionFilter(
            visibility = visibility,
            search     = search,
            category   = category,
            tag        = tag,
            archived   = archived,
            builtin    = builtin,
        )

        return await payloads.collections.list(scope, criteria)

    @router.post('/collections', response_model=CollectionRead, status_code=status.HTTP_201_CREATED)
    async def create_collection(scope: Scope, payload: CollectionCreate, payloads: Payloads) -> CollectionRead:
        """
        Create an empty collection owned by this tree's scope.
        """

        return await payloads.collections.create(scope, payload)

    @router.get('/categories', response_model=CategoryList)
    async def list_categories(scope: Scope, payloads: Payloads) -> CategoryList:
        """
        Suggested categories and the ones in use.
        """

        return await payloads.collections.categories(scope)

    @router.get('/collections/{collection_id}', response_model=CollectionRead)
    async def get_collection(scope: Scope, collection_id: int, payloads: Payloads) -> CollectionRead:
        """
        Get one collection.
        """

        return await payloads.collections.read(scope, collection_id)

    @router.patch('/collections/{collection_id}', response_model=CollectionRead)
    async def update_collection(scope: Scope, collection_id: int, payload: CollectionUpdate, payloads: Payloads) -> CollectionRead:
        """
        Rename, describe, categorise or tag a collection.
        """

        return await payloads.collections.update(scope, collection_id, payload)

    @router.post('/collections/{collection_id}/duplicate', response_model=CollectionRead, status_code=status.HTTP_201_CREATED)
    async def duplicate_collection(scope: Scope, collection_id: int, payload: CollectionDuplicate, payloads: Payloads) -> CollectionRead:
        """
        Copy a collection with all of its items.
        """

        return await payloads.collections.duplicate(scope, collection_id, payload)

    @router.post('/collections/{collection_id}/archive', response_model=CollectionRead)
    async def archive_collection(scope: Scope, collection_id: int, payloads: Payloads) -> CollectionRead:
        """
        Archive a collection: kept, read-only and hidden by default.
        """

        return await payloads.collections.set_archived(scope, collection_id, True)

    @router.post('/collections/{collection_id}/restore', response_model=CollectionRead)
    async def restore_collection(scope: Scope, collection_id: int, payloads: Payloads) -> CollectionRead:
        """
        Restore an archived collection.
        """

        return await payloads.collections.set_archived(scope, collection_id, False)

    @router.delete('/collections/{collection_id}', status_code=status.HTTP_204_NO_CONTENT)
    async def delete_collection(scope: Scope, collection_id: int, payloads: Payloads) -> None:
        """
        Delete a collection and its items.
        """

        await payloads.collections.delete(scope, collection_id)
