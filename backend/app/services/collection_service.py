"""
Request collections of a vault (`docs/guides/collections.md`).

Collections hold request definitions by vault; reading needs
`http_evidence.read` and changing needs `http_evidence.update` (they are
research data like history), exports carry definitions only, and an
import creates a new collection, never touching an existing one.
Definitions are never sent from here: opening one makes a Repeater tab,
where scope, the engagement rules and the emergency stop apply.
"""

from typing import Any, Dict, List

from sqlalchemy import delete, func, select

from app.core.agents.context import current_principal, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError, NotFoundError
from app.models import RequestCollection, RequestCollectionItem
from app.schemas.collections import (
    EXPORT_FORMAT, CollectionCreate, CollectionDetail, CollectionExport, RequestCollectionRead, CollectionUpdate, ItemInput, CollectionItemRead, ItemUpdate,
)
from app.schemas.repeater.fields import TabSettings
from app.services.base import BaseService
from app.services.vault_service import VaultService


EVENT = 'collection.updated'

MAX_COLLECTIONS = 200

MAX_ITEMS = 500


def actor() -> str:
    principal = current_principal()

    return 'agent' if principal is not None and principal.is_agent else 'user'


def item_values(payload: ItemInput) -> Dict[str, Any]:
    return {
        'name':                  payload.name,
        'raw':                   payload.raw,
        'scheme':                payload.scheme,
        'host':                  payload.host,
        'port':                  payload.port,
        'follow_redirects':      payload.settings.follow_redirects,
        'timeout':               payload.settings.timeout,
        'update_content_length': payload.settings.update_content_length,
        'note':                  payload.note,
    }


def item_read(row: RequestCollectionItem) -> CollectionItemRead:
    return CollectionItemRead(
        id            = row.id,
        collection_id = row.collection_id,
        position      = row.position,
        name          = row.name,
        raw           = row.raw,
        scheme        = row.scheme,
        host          = row.host,
        port          = row.port,
        settings      = TabSettings(follow_redirects=row.follow_redirects, timeout=row.timeout, update_content_length=row.update_content_length),
        note          = row.note,
        actor         = row.actor,
        created_at    = row.created_at,
        updated_at    = row.updated_at,
    )


class CollectionService(BaseService):
    """
    Create, change, export and import request collections.
    """

    def __init__(self, session, bus):
        super().__init__(session, bus)

        self.vaults = VaultService(session, bus)

    async def owned(self, vault_id: int, collection_id: int) -> RequestCollection:
        row = await self.session.get(RequestCollection, collection_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Collection', collection_id)

        return row

    async def owned_item(self, vault_id: int, collection_id: int, item_id: int) -> RequestCollectionItem:
        row = await self.session.get(RequestCollectionItem, item_id)

        if row is None or row.vault_id != vault_id or row.collection_id != collection_id:
            raise NotFoundError('Collection item', item_id)

        return row

    async def items(self, collection_id: int) -> List[RequestCollectionItem]:
        result = await self.session.execute(select(RequestCollectionItem).where(RequestCollectionItem.collection_id == collection_id).order_by(RequestCollectionItem.position, RequestCollectionItem.id))

        return list(result.scalars().all())

    async def read(self, row: RequestCollection) -> RequestCollectionRead:
        count = (await self.session.execute(select(func.count()).select_from(RequestCollectionItem).where(RequestCollectionItem.collection_id == row.id))).scalar_one()

        return RequestCollectionRead(id=row.id, vault_id=row.vault_id, name=row.name, description=row.description, item_count=count, created_at=row.created_at, updated_at=row.updated_at)

    async def changed(self, vault_id: int, collection_id: int, action: str) -> None:
        await self.announce(EVENT, {'collection_id': collection_id, 'action': action}, vault_id=vault_id)

    async def list(self, vault_id: int) -> List[RequestCollectionRead]:
        require(Resource.HTTP_EVIDENCE, Action.READ, vault_id)

        await self.vaults.get(vault_id)
        rows = (await self.session.execute(select(RequestCollection).where(RequestCollection.vault_id == vault_id).order_by(func.lower(RequestCollection.name), RequestCollection.id))).scalars().all()

        return [await self.read(row) for row in rows]

    async def get(self, vault_id: int, collection_id: int) -> CollectionDetail:
        require(Resource.HTTP_EVIDENCE, Action.READ, vault_id)

        row = await self.owned(vault_id, collection_id)
        summary = await self.read(row)

        return CollectionDetail(**summary.model_dump(), items=[item_read(item) for item in await self.items(row.id)])

    async def create(self, vault_id: int, payload: CollectionCreate) -> RequestCollectionRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE, vault_id)

        await self.vaults.get(vault_id)
        count = (await self.session.execute(select(func.count()).select_from(RequestCollection).where(RequestCollection.vault_id == vault_id))).scalar_one()

        if count >= MAX_COLLECTIONS:
            raise InvalidValueError(f'A workspace holds at most {MAX_COLLECTIONS} collections', details={'limit': MAX_COLLECTIONS})

        row = RequestCollection(vault_id=vault_id, name=payload.name, description=payload.description)
        self.session.add(row)
        await self.session.flush()
        await self.commit()
        await self.changed(vault_id, row.id, 'created')

        return await self.read(row)

    async def update(self, vault_id: int, collection_id: int, payload: CollectionUpdate) -> RequestCollectionRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE, vault_id)

        row = await self.owned(vault_id, collection_id)

        for key, value in payload.model_dump(exclude_unset=True).items():
            setattr(row, key, value)

        await self.commit()
        await self.session.refresh(row)
        await self.changed(vault_id, row.id, 'updated')

        return await self.read(row)

    async def remove(self, vault_id: int, collection_id: int) -> None:
        require(Resource.HTTP_EVIDENCE, Action.DELETE, vault_id)

        row = await self.owned(vault_id, collection_id)

        await self.session.execute(delete(RequestCollectionItem).where(RequestCollectionItem.collection_id == row.id))
        await self.session.delete(row)
        await self.commit()
        await self.changed(vault_id, collection_id, 'deleted')

    async def add_item(self, vault_id: int, collection_id: int, payload: ItemInput) -> CollectionItemRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE, vault_id)

        row = await self.owned(vault_id, collection_id)
        existing = await self.items(row.id)

        if len(existing) >= MAX_ITEMS:
            raise InvalidValueError(f'A collection holds at most {MAX_ITEMS} requests', details={'limit': MAX_ITEMS})

        item = RequestCollectionItem(collection_id=row.id, vault_id=vault_id, position=len(existing), actor=actor(), **item_values(payload))
        self.session.add(item)
        await self.session.flush()
        await self.commit()
        await self.changed(vault_id, row.id, 'item_added')

        return item_read(item)

    async def update_item(self, vault_id: int, collection_id: int, item_id: int, payload: ItemUpdate) -> CollectionItemRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE, vault_id)

        item = await self.owned_item(vault_id, collection_id, item_id)
        changes = payload.model_dump(exclude_unset=True, exclude={'settings', 'position'})

        for key, value in changes.items():
            setattr(item, key, value)

        if payload.settings is not None:
            item.follow_redirects = payload.settings.follow_redirects
            item.timeout = payload.settings.timeout
            item.update_content_length = payload.settings.update_content_length

        if payload.position is not None:
            ordered = [row for row in await self.items(collection_id) if row.id != item.id]
            ordered.insert(min(payload.position, len(ordered)), item)

            for index, row in enumerate(ordered):
                row.position = index

        await self.commit()
        await self.session.refresh(item)
        await self.changed(vault_id, collection_id, 'item_updated')

        return item_read(item)

    async def remove_item(self, vault_id: int, collection_id: int, item_id: int) -> None:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE, vault_id)

        item = await self.owned_item(vault_id, collection_id, item_id)

        await self.session.delete(item)
        await self.session.flush()

        for index, row in enumerate(await self.items(collection_id)):
            row.position = index

        await self.commit()
        await self.changed(vault_id, collection_id, 'item_removed')

    async def export(self, vault_id: int, collection_id: int) -> CollectionExport:
        """
        A collection as JSON to import elsewhere; definitions only.
        """

        detail = await self.get(vault_id, collection_id)

        return CollectionExport(
            name        = detail.name,
            description = detail.description,
            items       = [ItemInput(name=item.name, raw=item.raw, scheme=item.scheme, host=item.host, port=item.port, settings=item.settings, note=item.note) for item in detail.items],
        )

    async def import_collection(self, vault_id: int, payload: CollectionExport) -> RequestCollectionRead:
        """
        Create a new collection from an export.

        Raises:
            InvalidValueError: Another format, or too many collections.
        """

        if payload.format != EXPORT_FORMAT:
            raise InvalidValueError(f'Expected a {EXPORT_FORMAT} export', details={'field': 'format', 'format': payload.format})

        created = await self.create(vault_id, CollectionCreate(name=payload.name, description=payload.description))

        for index, item in enumerate(payload.items):
            self.session.add(RequestCollectionItem(collection_id=created.id, vault_id=vault_id, position=index, actor=actor(), **item_values(item)))

        await self.commit()
        await self.changed(vault_id, created.id, 'imported')

        return await self.read(await self.owned(vault_id, created.id))
