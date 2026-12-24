"""
Who may reach which payload collection, and the plumbing every payload
use case shares.

There is one library: the lists the user and agents make, and the
built-in ones, which are read-only. An agent needs the `payloads` grant of
the change it makes (`guard_change`); the user is never restricted.
"""

from typing import Any, Dict

from app.core.agents import Action, Resource, require
from app.core.exceptions import InvalidStateError, NotFoundError
from app.core.redaction import in_agent_call
from app.models import PayloadActor, PayloadCollection
from app.repositories import PayloadCollectionRepository, PayloadItemRepository
from app.schemas.payloads import CollectionRead
from app.services.base import BaseService


COLLECTION_EVENT = 'payload.collection.updated'

ITEMS_EVENT = 'payload.items.updated'


def current_actor() -> PayloadActor:
    """
    Who is making the change: an agent inside an MCP call, else the user.

    Returns:
        The actor recorded on new collections and items.
    """

    return PayloadActor.AGENT if in_agent_call() else PayloadActor.USER


class PayloadAccess(BaseService):
    """
    Shared lookups, serialisation and events of the payload services.
    """

    @property
    def collections(self) -> PayloadCollectionRepository:
        """
        Collection repository bound to this unit of work.
        """

        return PayloadCollectionRepository(self.session)

    @property
    def items(self) -> PayloadItemRepository:
        """
        Item repository bound to this unit of work.
        """

        return PayloadItemRepository(self.session)

    async def collection(self, collection_id: int) -> PayloadCollection:
        """
        Fetch a collection.

        Args:
            collection_id: Collection primary key.

        Returns:
            The collection.

        Raises:
            NotFoundError: The collection does not exist.
        """

        collection = await self.collections.get(collection_id)

        if collection is None:
            raise NotFoundError('Payload collection', collection_id)

        return collection

    @staticmethod
    def guard_change(collection: PayloadCollection, action: Action) -> None:
        """
        Refuse an agent without the grant changing a collection.

        Raises:
            PermissionDeniedError: The grant is missing.
        """

        require(Resource.PAYLOADS, action)

    @staticmethod
    def guard_builtin(collection: PayloadCollection) -> None:
        """
        Refuse changing a built-in list, which is read-only: it is shipped
        with Phantom and updated with it. Make a copy to change its values.

        Raises:
            InvalidStateError: The collection is a built-in list.
        """

        if collection.builtin_key is not None:
            raise InvalidStateError(
                f'"{collection.name}" is a built-in list and is read-only; make a copy to change it',
                details = {'collection_id': collection.id, 'builtin': True},
            )

    async def writable(self, collection_id: int, action: Action = Action.UPDATE) -> PayloadCollection:
        """
        Fetch a collection whose items may change.

        Args:
            collection_id: Collection primary key.
            action: The change, for the grant.

        Returns:
            The collection.

        Raises:
            InvalidStateError: The collection is archived.
            PermissionDeniedError: The grant is missing.
        """

        collection = await self.collection(collection_id)

        self.guard_change(collection, action)
        self.guard_builtin(collection)

        if collection.archived_at is not None:
            raise InvalidStateError(
                f'Payload collection "{collection.name}" is archived; restore it to change its items',
                details = {'collection_id': collection_id},
            )

        return collection

    @staticmethod
    def serialize(collection: PayloadCollection) -> CollectionRead:
        """
        API representation of a collection.

        Args:
            collection: Collection entity.

        Returns:
            CollectionRead.
        """

        return CollectionRead(
            id          = collection.id,
            uid         = collection.uid,
            name        = collection.name,
            description = collection.description,
            category    = collection.category,
            tags        = list(collection.tags or []),
            origin      = collection.origin,
            source_ref  = collection.source_ref,
            actor       = collection.actor,
            builtin     = collection.builtin_key is not None,
            read_only   = collection.builtin_key is not None,
            item_count  = collection.item_count or 0,
            total_bytes = collection.total_bytes or 0,
            archived    = collection.archived_at is not None,
            archived_at = collection.archived_at,
            created_at  = collection.created_at,
            updated_at  = collection.updated_at,
        )

    async def reload(self, collection: PayloadCollection) -> CollectionRead:
        """
        Re-read a collection after statements that bypassed the ORM, such as
        the atomic total updates, and serialise it.

        Args:
            collection: Persistent collection.

        Returns:
            Its current representation.
        """

        await self.session.refresh(collection)

        return self.serialize(collection)

    async def collection_changed(self, action: str, collection: CollectionRead) -> None:
        """
        Announce a change to a collection's metadata or lifecycle.

        Args:
            action: `created`, `updated`, `duplicated`, `archived`,
                `restored` or `deleted`.
            collection: The collection after the change.
        """

        await self.announce(
            COLLECTION_EVENT,
            {'action': action, 'collection': collection.model_dump(mode='json')},
        )

    async def items_changed(self, action: str, collection: CollectionRead, affected: int, **extra: Any) -> None:
        """
        Announce a change to a collection's items.

        Args:
            action: `appended`, `updated`, `deleted`, `normalized` or
                `imported`.
            collection: The collection after the change.
            affected: Number of items touched.
            **extra: Additional event fields.
        """

        data: Dict[str, Any] = {
            'action':        action,
            'collection_id': collection.id,
            'affected':      affected,
            'item_count':    collection.item_count,
            'total_bytes':   collection.total_bytes,
            **extra,
        }

        await self.announce(ITEMS_EVENT, data)
