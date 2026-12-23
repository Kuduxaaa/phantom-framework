"""
Who may reach which payload collection, and the plumbing every payload
use case shares.

Collections are owned by a vault or by nobody (global). A use case runs in
a `PayloadScope`: the global library (`vault_id` None), or one vault. A
vault scope reaches its own collections and the global ones; the global
scope reaches only global collections. A collection outside the scope is
reported as not found, so ids of other vaults' collections reveal nothing.

Changing a global collection affects every vault, so an agent needs the
`payloads_global` grant for it even when it reaches the collection from a
vault (`guard_global`); the user is never restricted.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional

from app.core.agents import Action, Resource, require
from app.core.exceptions import InvalidStateError, NotFoundError
from app.core.redaction import in_agent_call
from app.models import PayloadActor, PayloadCollection
from app.repositories import PayloadCollectionRepository, PayloadItemRepository
from app.schemas.payloads import CollectionRead
from app.services.base import BaseService
from app.services.vault_service import VaultService


COLLECTION_EVENT = 'payload.collection.updated'

ITEMS_EVENT = 'payload.items.updated'


@dataclass(frozen=True)
class PayloadScope:
    """
    The context a payload use case runs in.

    Attributes:
        vault_id: The vault of the route, or None for the global library.
    """

    vault_id: Optional[int] = None

    def reaches(self, collection: PayloadCollection) -> bool:
        """
        Whether a collection is reachable in this scope.

        Args:
            collection: Collection entity.

        Returns:
            True for global collections and the scope's own vault ones.
        """

        return collection.vault_id is None or collection.vault_id == self.vault_id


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

    async def scope(self, vault_id: Optional[int] = None) -> PayloadScope:
        """
        Build the scope of a route or tool call.

        Args:
            vault_id: The vault, or None for the global library.

        Returns:
            The scope.

        Raises:
            NotFoundError: The vault does not exist.
        """

        if vault_id is not None:
            await VaultService(self.session, self.bus).get(vault_id)

        return PayloadScope(vault_id)

    async def collection(self, scope: PayloadScope, collection_id: int) -> PayloadCollection:
        """
        Fetch a collection reachable in a scope.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.

        Returns:
            The collection.

        Raises:
            NotFoundError: The collection does not exist or belongs to
                another vault.
        """

        collection = await self.collections.get(collection_id)

        if collection is None or not scope.reaches(collection):
            raise NotFoundError('Payload collection', collection_id)

        return collection

    @staticmethod
    def guard_global(collection: PayloadCollection, action: Action) -> None:
        """
        Refuse an agent without `payloads_global` changing a global
        collection.

        Raises:
            PermissionDeniedError: The grant is missing.
        """

        if collection.vault_id is None:
            require(Resource.PAYLOADS_GLOBAL, action)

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

    async def writable(self, scope: PayloadScope, collection_id: int, action: Action = Action.UPDATE) -> PayloadCollection:
        """
        Fetch a collection whose items may change.

        Args:
            scope: Context of the call.
            collection_id: Collection primary key.
            action: The change, for the global-collection grant.

        Returns:
            The collection.

        Raises:
            InvalidStateError: The collection is archived.
            PermissionDeniedError: A global collection and no grant.
        """

        collection = await self.collection(scope, collection_id)

        self.guard_global(collection, action)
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
            vault_id    = collection.vault_id,
            scope       = 'global' if collection.vault_id is None else 'vault',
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
            vault_id = collection.vault_id,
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

        await self.announce(ITEMS_EVENT, data, vault_id=collection.vault_id)
