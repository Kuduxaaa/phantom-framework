"""
Payload collection use cases: list, create, rename, duplicate, archive
and delete.
"""

from datetime import datetime, timezone
from typing import List, Optional

from app.core.agents import Action
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.payloads.limits import MAX_COLLECTIONS_PER_SCOPE, MAX_NAME_LENGTH, SUGGESTED_CATEGORIES
from app.models import CollectionOrigin
from app.repositories import CollectionFilter
from app.schemas.payloads import (
    CategoryList,
    CollectionCreate,
    CollectionDuplicate,
    CollectionRead,
    CollectionUpdate,
)
from app.services.payloads.access import PayloadAccess, current_actor


class PayloadCollectionService(PayloadAccess):
    """
    Manage payload collections.
    """

    async def list(self, criteria: CollectionFilter) -> List[CollectionRead]:
        """
        List the collections reachable in a scope.

        Args:
            criteria: Filters.

        Returns:
            Collections by name.
        """

        return [self.serialize(collection) for collection in await self.collections.search(criteria)]

    async def categories(self) -> CategoryList:
        """
        Suggested categories and the ones reachable collections use.

        Args:

        Returns:
            Both lists.
        """

        reachable = await self.collections.search(CollectionFilter(archived='include'))
        in_use = sorted({collection.category for collection in reachable if collection.category})

        return CategoryList(suggested=list(SUGGESTED_CATEGORIES), in_use=in_use)

    async def read(self, collection_id: int) -> CollectionRead:
        """
        Get one collection.

        Args:
            collection_id: Collection primary key.

        Returns:
            The collection.
        """

        return self.serialize(await self.collection(collection_id))

    async def create(self, payload: CollectionCreate) -> CollectionRead:
        """
        Create an empty collection.

        Args:
            payload: Validated input.

        Returns:
            The new collection.
        """

        await self._check_room()
        await self._check_name(payload.name)

        collection = await self.collections.create({
            **payload.model_dump(),
            'origin':   CollectionOrigin.MANUAL,
            'actor':    current_actor(),
        })

        await self.commit()

        result = self.serialize(collection)
        await self.collection_changed('created', result)

        return result

    async def update(self, collection_id: int, payload: CollectionUpdate) -> CollectionRead:
        """
        Rename, describe, categorise or tag a collection.

        Args:
            collection_id: Collection primary key.
            payload: Fields to change.

        Returns:
            The updated collection.
        """

        collection = await self.collection(collection_id)

        self.guard_change(collection, Action.UPDATE)
        self.guard_builtin(collection)

        changes = payload.model_dump(exclude_unset=True)

        if changes.get('name') is None:
            changes.pop('name', None)

        if changes.get('tags') is None:
            changes.pop('tags', None)

        if 'name' in changes:
            await self._check_name(changes['name'], exclude_id=collection.id)

        await self.collections.update(collection, changes)
        await self.commit()

        result = self.serialize(collection)
        await self.collection_changed('updated', result)

        return result

    async def duplicate(self, collection_id: int, payload: CollectionDuplicate) -> CollectionRead:
        """
        Copy a collection with its items, in order and with their
        provenance. The copy is never archived.

        Args:
            collection_id: Collection to copy.
            payload: Name of the copy.

        Returns:
            The new collection.
        """

        original = await self.collection(collection_id)
        await self._check_room()

        name = payload.name or await self._copy_name(original.name)

        await self._check_name(name)

        copy = await self.collections.create({
            'name':        name,
            'description': original.description,
            'category':    original.category,
            'tags':        list(original.tags or []),
            'origin':      CollectionOrigin.DUPLICATE,
            'source_ref':  original.uid,
            'actor':       current_actor(),
        })

        await self.items.copy(original.id, copy.id)
        await self.collections.set_totals(copy.id, original.item_count or 0, original.total_bytes or 0)
        await self.commit()

        result = await self.reload(copy)
        await self.collection_changed('duplicated', result)

        return result

    async def set_archived(self, collection_id: int, archived: bool) -> CollectionRead:
        """
        Archive a collection (kept, hidden from default listings and
        read-only) or restore it.

        Args:
            collection_id: Collection primary key.
            archived: Archive (True) or restore (False).

        Returns:
            The collection.
        """

        collection = await self.collection(collection_id)

        self.guard_change(collection, Action.UPDATE)

        if archived and collection.archived_at is None:
            await self.collections.update(collection, {'archived_at': datetime.now(timezone.utc)})

        elif not archived and collection.archived_at is not None:
            await self.collections.update(collection, {'archived_at': None})

        await self.commit()

        result = self.serialize(collection)
        await self.collection_changed('archived' if archived else 'restored', result)

        return result

    async def delete(self, collection_id: int) -> None:
        """
        Delete a collection and all of its items.

        Args:
            collection_id: Collection primary key.
        """

        collection = await self.collection(collection_id)

        self.guard_change(collection, Action.DELETE)
        self.guard_builtin(collection)

        result = self.serialize(collection)

        await self.collections.delete(collection)
        await self.commit()

        await self.collection_changed('deleted', result)

    async def _check_room(self) -> None:
        """
        Refuse a new collection when the library is full.
        """

        if await self.collections.count_own() >= MAX_COLLECTIONS_PER_SCOPE:
            raise InvalidValueError(
                f'The library holds at most {MAX_COLLECTIONS_PER_SCOPE:,} payload collections',
                details = {'limit': MAX_COLLECTIONS_PER_SCOPE},
            )

    async def _check_name(self, name: str, exclude_id: Optional[int] = None) -> None:
        """
        Refuse a name already in use (case-insensitive).
        """

        if await self.collections.name_taken(name, exclude_id):
            raise ConflictError(f'A payload collection named "{name}" already exists here', details={'field': 'name'})

    async def _copy_name(self, name: str) -> str:
        """
        A free name for a copy: "name (copy)", then "name (copy 2)", ...
        """

        for number in range(1, 1000):
            suffix = ' (copy)' if number == 1 else f' (copy {number})'
            candidate = name[:MAX_NAME_LENGTH - len(suffix)] + suffix

            if not await self.collections.name_taken(candidate):
                return candidate

        raise ConflictError('No free name for the copy; pass a name', details={'field': 'name'})
