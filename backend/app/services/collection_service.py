"""
Request collections of a workspace (`docs/guides/collections.md`).

Collections hold request definitions by workspace; reading needs
`http_evidence.read` and changing needs `http_evidence.update` (they are
research data like history), exports carry definitions only, and an
import creates a new collection, never touching an existing one.
Definitions are never sent from here: opening one makes a Repeater tab,
where scope, the engagement rules and the emergency stop apply.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy import delete, func, select

from app.core.agents.context import current_principal, require
from app.core.agents.permissions import Action, Resource
from app.core.collections.graphql_import import collection_items as graphql_collection_items
from app.core.collections.openapi_import import collection_items as openapi_collection_items
from app.core.collections.postman_import import collection_items as postman_collection_items
from app.core.exceptions import InvalidValueError, NotFoundError
from app.models import RequestCollection, RequestCollectionItem
from app.schemas.collections import (
    EXPORT_FORMAT, CollectionCreate, CollectionDetail, CollectionExport, GraphQlImportResult, OpenApiImportResult, PostmanImportResult, RequestCollectionRead, CollectionUpdate, ItemInput,
    CollectionItemRead, ItemUpdate,
)
from app.schemas.repeater.fields import TabSettings
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


EVENT = 'collection.updated'

MAX_COLLECTIONS = 200

MAX_ITEMS = 500

PREVIEW_OPERATIONS = 20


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

        self.workspace = WorkspaceService(session, bus)

    async def owned(self, collection_id: int) -> RequestCollection:
        row = await self.session.get(RequestCollection, collection_id)

        if row is None:
            raise NotFoundError('Collection', collection_id)

        return row

    async def owned_item(self, collection_id: int, item_id: int) -> RequestCollectionItem:
        row = await self.session.get(RequestCollectionItem, item_id)

        if row is None or row.collection_id != collection_id:
            raise NotFoundError('Collection item', item_id)

        return row

    async def items(self, collection_id: int) -> List[RequestCollectionItem]:
        result = await self.session.execute(select(RequestCollectionItem).where(RequestCollectionItem.collection_id == collection_id).order_by(RequestCollectionItem.position, RequestCollectionItem.id))

        return list(result.scalars().all())

    async def read(self, row: RequestCollection) -> RequestCollectionRead:
        count = (await self.session.execute(select(func.count()).select_from(RequestCollectionItem).where(RequestCollectionItem.collection_id == row.id))).scalar_one()

        return RequestCollectionRead(id=row.id, name=row.name, description=row.description, item_count=count, created_at=row.created_at, updated_at=row.updated_at)

    async def changed(self, collection_id: int, action: str) -> None:
        await self.announce(EVENT, {'collection_id': collection_id, 'action': action})

    async def list(self) -> List[RequestCollectionRead]:
        require(Resource.HTTP_EVIDENCE, Action.READ)

        await self.workspace.get()
        rows = (await self.session.execute(select(RequestCollection).order_by(func.lower(RequestCollection.name), RequestCollection.id))).scalars().all()

        return [await self.read(row) for row in rows]

    async def get(self, collection_id: int) -> CollectionDetail:
        require(Resource.HTTP_EVIDENCE, Action.READ)

        row = await self.owned(collection_id)
        summary = await self.read(row)

        return CollectionDetail(**summary.model_dump(), items=[item_read(item) for item in await self.items(row.id)])

    async def create(self, payload: CollectionCreate) -> RequestCollectionRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        await self.workspace.get()
        count = (await self.session.execute(select(func.count()).select_from(RequestCollection))).scalar_one()

        if count >= MAX_COLLECTIONS:
            raise InvalidValueError(f'A workspace holds at most {MAX_COLLECTIONS} collections', details={'limit': MAX_COLLECTIONS})

        row = RequestCollection(name=payload.name, description=payload.description)
        self.session.add(row)
        await self.session.flush()
        await self.commit()
        await self.changed(row.id, 'created')

        return await self.read(row)

    async def update(self, collection_id: int, payload: CollectionUpdate) -> RequestCollectionRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        row = await self.owned(collection_id)

        for key, value in payload.model_dump(exclude_unset=True).items():
            setattr(row, key, value)

        await self.commit()
        await self.session.refresh(row)
        await self.changed(row.id, 'updated')

        return await self.read(row)

    async def remove(self, collection_id: int) -> None:
        require(Resource.HTTP_EVIDENCE, Action.DELETE)

        row = await self.owned(collection_id)

        await self.session.execute(delete(RequestCollectionItem).where(RequestCollectionItem.collection_id == row.id))
        await self.session.delete(row)
        await self.commit()
        await self.changed(collection_id, 'deleted')

    async def add_item(self, collection_id: int, payload: ItemInput) -> CollectionItemRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        row = await self.owned(collection_id)
        existing = await self.items(row.id)

        if len(existing) >= MAX_ITEMS:
            raise InvalidValueError(f'A collection holds at most {MAX_ITEMS} requests', details={'limit': MAX_ITEMS})

        item = RequestCollectionItem(collection_id=row.id, position=len(existing), actor=actor(), **item_values(payload))
        self.session.add(item)
        await self.session.flush()
        await self.commit()
        await self.changed(row.id, 'item_added')

        return item_read(item)

    async def update_item(self, collection_id: int, item_id: int, payload: ItemUpdate) -> CollectionItemRead:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        item = await self.owned_item(collection_id, item_id)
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
        await self.changed(collection_id, 'item_updated')

        return item_read(item)

    async def remove_item(self, collection_id: int, item_id: int) -> None:
        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        item = await self.owned_item(collection_id, item_id)

        await self.session.delete(item)
        await self.session.flush()

        for index, row in enumerate(await self.items(collection_id)):
            row.position = index

        await self.commit()
        await self.changed(collection_id, 'item_removed')

    async def export(self, collection_id: int) -> CollectionExport:
        """
        A collection as JSON to import elsewhere; definitions only.
        """

        detail = await self.get(collection_id)

        return CollectionExport(
            name        = detail.name,
            description = detail.description,
            items       = [ItemInput(name=item.name, raw=item.raw, scheme=item.scheme, host=item.host, port=item.port, settings=item.settings, note=item.note) for item in detail.items],
        )

    async def import_collection(self, payload: CollectionExport) -> RequestCollectionRead:
        """
        Create a new collection from an export.

        Raises:
            InvalidValueError: Another format, or too many collections.
        """

        if payload.format != EXPORT_FORMAT:
            raise InvalidValueError(f'Expected a {EXPORT_FORMAT} export', details={'field': 'format', 'format': payload.format})

        created = await self.create(CollectionCreate(name=payload.name, description=payload.description))

        for index, item in enumerate(payload.items):
            self.session.add(RequestCollectionItem(collection_id=created.id, position=index, actor=actor(), **item_values(item)))

        await self.commit()
        await self.changed(created.id, 'imported')

        return await self.read(await self.owned(created.id))

    async def import_openapi(self, name: str, description: Optional[str], content: str, base_url: Optional[str], dry_run: bool) -> OpenApiImportResult:
        """
        Create a collection from an OpenAPI or Swagger description: one
        request definition per operation, or preview it with `dry_run`.

        Raises:
            InvalidValueError: Not a description, no base URL, too many
                operations, or (when not a dry run) too many collections.
        """

        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        items = openapi_collection_items(content, base_url)
        preview = [item.name for item in items[:PREVIEW_OPERATIONS]]

        if dry_run:
            return OpenApiImportResult(dry_run=True, operations=len(items), preview=preview)

        created = await self.create(CollectionCreate(name=name, description=description))

        for index, item in enumerate(items):
            self.session.add(RequestCollectionItem(collection_id=created.id, position=index, actor=actor(), **item_values(item)))

        await self.commit()
        await self.changed(created.id, 'imported')

        return OpenApiImportResult(dry_run=False, operations=len(items), preview=preview, collection=await self.get(created.id))

    async def import_postman(self, name: str, description: Optional[str], content: str, dry_run: bool) -> PostmanImportResult:
        """
        Create a collection from a Postman collection export: one request
        definition per request item, folders read recursively, or
        preview it with `dry_run`.

        Raises:
            InvalidValueError: Not a collection, a request's url is not
                an absolute http(s) one, too many requests, or (when not
                a dry run) too many collections.
        """

        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        items = postman_collection_items(content)
        preview = [item.name for item in items[:PREVIEW_OPERATIONS]]

        if dry_run:
            return PostmanImportResult(dry_run=True, requests=len(items), preview=preview)

        created = await self.create(CollectionCreate(name=name, description=description))

        for index, item in enumerate(items):
            self.session.add(RequestCollectionItem(collection_id=created.id, position=index, actor=actor(), **item_values(item)))

        await self.commit()
        await self.changed(created.id, 'imported')

        return PostmanImportResult(dry_run=False, requests=len(items), preview=preview, collection=await self.get(created.id))

    async def import_graphql(self, name: str, description: Optional[str], content: str, base_url: str, dry_run: bool) -> GraphQlImportResult:
        """
        Create a collection from a GraphQL introspection result: one
        request definition per query or mutation root field with a
        usable selection, or preview it with `dry_run`.

        Raises:
            InvalidValueError: Not an introspection result, no base
                URL, too many operations, or (when not a dry run) too
                many collections.
        """

        require(Resource.HTTP_EVIDENCE, Action.UPDATE)

        items = graphql_collection_items(content, base_url)
        preview = [item.name for item in items[:PREVIEW_OPERATIONS]]

        if dry_run:
            return GraphQlImportResult(dry_run=True, operations=len(items), preview=preview)

        created = await self.create(CollectionCreate(name=name, description=description))

        for index, item in enumerate(items):
            self.session.add(RequestCollectionItem(collection_id=created.id, position=index, actor=actor(), **item_values(item)))

        await self.commit()
        await self.changed(created.id, 'imported')

        return GraphQlImportResult(dry_run=False, operations=len(items), preview=preview, collection=await self.get(created.id))
