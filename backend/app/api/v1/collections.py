"""
Request collections of a workspace (`docs/guides/collections.md`).
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, File, Query, Response, UploadFile

from app.api.deps import Collections
from app.core.collections.graphql_import import MAX_DOCUMENT_BYTES as MAX_GRAPHQL_BYTES
from app.core.collections.openapi_import import MAX_DOCUMENT_BYTES as MAX_OPENAPI_BYTES
from app.core.collections.postman_import import MAX_DOCUMENT_BYTES as MAX_POSTMAN_BYTES
from app.core.exceptions import InvalidValueError
from app.schemas.collections import (
    CollectionCreate, CollectionDetail, CollectionExport, GraphQlImportResult, OpenApiImportResult, PostmanImportResult, RequestCollectionRead, CollectionUpdate, ItemInput, CollectionItemRead,
    ItemUpdate,
)


router = APIRouter(prefix='/collections', tags=['collections'])


@router.get('', response_model=List[RequestCollectionRead])
async def list_collections(collections: Collections) -> List[RequestCollectionRead]:
    """
    The workspace's collections, by name.
    """

    return await collections.list()


@router.post('', response_model=RequestCollectionRead, status_code=201)
async def create_collection(payload: CollectionCreate, collections: Collections) -> RequestCollectionRead:
    """
    Create a collection (at most 200).
    """

    return await collections.create(payload)


@router.post('/import', response_model=RequestCollectionRead, status_code=201)
async def import_collection(payload: CollectionExport, collections: Collections) -> RequestCollectionRead:
    """
    Create a new collection from an export (`phantom.collection/1`).
    """

    return await collections.import_collection(payload)


@router.post('/import-openapi', response_model=OpenApiImportResult)
async def import_openapi(
    collections: Collections,
    file:        Annotated[UploadFile, File(description='An OpenAPI 3 or Swagger 2 description, JSON or YAML, at most 10 MB.')],
    name:        str = Query(..., min_length=1, max_length=120),
    description: Optional[str] = Query(default=None, max_length=500),
    base_url:    Optional[str] = Query(default=None, max_length=2048),
    dry_run:     bool = False,
) -> OpenApiImportResult:
    """
    Create a collection from an OpenAPI or Swagger description (multipart
    field `file`): one request definition per operation, each a raw
    request to fill in and send from Repeater, nothing sent here.

    `dry_run=true` only counts the operations and previews their names.
    The description's first absolute `servers[].url` (3.x) or `schemes`,
    `host` and `basePath` (2.0) gives the base URL unless `base_url` is
    given; refused (422) without either, or with more than 500
    operations.
    """

    if file.size is not None and file.size > MAX_OPENAPI_BYTES:
        raise InvalidValueError(f'A description is at most {MAX_OPENAPI_BYTES} bytes', details={'limit': MAX_OPENAPI_BYTES})

    data = await file.read(MAX_OPENAPI_BYTES + 1)

    try:
        content = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise InvalidValueError('The description is not UTF-8 text') from error

    return await collections.import_openapi(name, description, content, base_url, dry_run)


@router.post('/import-postman', response_model=PostmanImportResult)
async def import_postman(
    collections: Collections,
    file:        Annotated[UploadFile, File(description='A Postman collection export (v2.x JSON), at most 10 MB.')],
    name:        str = Query(..., min_length=1, max_length=120),
    description: Optional[str] = Query(default=None, max_length=500),
    dry_run:     bool = False,
) -> PostmanImportResult:
    """
    Create a collection from a Postman collection export (multipart
    field `file`): one request definition per request item, folders
    read recursively and named by their folder path, nothing sent here.

    `dry_run=true` only counts the requests and previews their names. A
    `{{name}}` is replaced from the collection's own top-level
    `variable` list when it names one; an external Postman environment
    is not read. Refused (422) when a request's url is not absolute
    http(s), or with more than 500 requests.
    """

    if file.size is not None and file.size > MAX_POSTMAN_BYTES:
        raise InvalidValueError(f'A collection is at most {MAX_POSTMAN_BYTES} bytes', details={'limit': MAX_POSTMAN_BYTES})

    data = await file.read(MAX_POSTMAN_BYTES + 1)

    try:
        content = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise InvalidValueError('The collection is not UTF-8 text') from error

    return await collections.import_postman(name, description, content, dry_run)


@router.post('/import-graphql', response_model=GraphQlImportResult)
async def import_graphql(
    collections: Collections,
    file:        Annotated[UploadFile, File(description='A GraphQL introspection result, JSON, at most 10 MB.')],
    name:        str = Query(..., min_length=1, max_length=120),
    base_url:    str = Query(..., max_length=2048),
    description: Optional[str] = Query(default=None, max_length=500),
    dry_run:     bool = False,
) -> GraphQlImportResult:
    """
    Create a collection from a GraphQL introspection result (multipart
    field `file`): one request definition per query or mutation root
    field, each a raw POST to `base_url` to fill in and send from
    Repeater, nothing sent here. A field whose return type needs a
    selection this cannot build is left out.

    `dry_run=true` only counts the operations and previews their names.
    `base_url` is always required: an introspection result never
    carries its own endpoint. Refused (422) with more than 500
    operations.
    """

    if file.size is not None and file.size > MAX_GRAPHQL_BYTES:
        raise InvalidValueError(f'A description is at most {MAX_GRAPHQL_BYTES} bytes', details={'limit': MAX_GRAPHQL_BYTES})

    data = await file.read(MAX_GRAPHQL_BYTES + 1)

    try:
        content = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise InvalidValueError('The description is not UTF-8 text') from error

    return await collections.import_graphql(name, description, content, base_url, dry_run)


@router.get('/{collection_id}', response_model=CollectionDetail)
async def get_collection(collection_id: int, collections: Collections) -> CollectionDetail:
    """
    A collection with its requests in order.
    """

    return await collections.get(collection_id)


@router.patch('/{collection_id}', response_model=RequestCollectionRead)
async def update_collection(collection_id: int, payload: CollectionUpdate, collections: Collections) -> RequestCollectionRead:
    """
    Rename a collection or change its description.
    """

    return await collections.update(collection_id, payload)


@router.delete('/{collection_id}', status_code=204)
async def delete_collection(collection_id: int, collections: Collections) -> Response:
    """
    Delete a collection and its requests.
    """

    await collections.remove(collection_id)

    return Response(status_code=204)


@router.get('/{collection_id}/export', response_model=CollectionExport)
async def export_collection(collection_id: int, collections: Collections) -> CollectionExport:
    """
    The collection as JSON to import elsewhere: definitions only, no ids.
    """

    return await collections.export(collection_id)


@router.post('/{collection_id}/items', response_model=CollectionItemRead, status_code=201)
async def add_item(collection_id: int, payload: ItemInput, collections: Collections) -> CollectionItemRead:
    """
    Add a request definition at the end (at most 500 per collection).
    """

    return await collections.add_item(collection_id, payload)


@router.patch('/{collection_id}/items/{item_id}', response_model=CollectionItemRead)
async def update_item(collection_id: int, item_id: int, payload: ItemUpdate, collections: Collections) -> CollectionItemRead:
    """
    Change a request definition, or move it with `position`.
    """

    return await collections.update_item(collection_id, item_id, payload)


@router.delete('/{collection_id}/items/{item_id}', status_code=204)
async def remove_item(collection_id: int, item_id: int, collections: Collections) -> Response:
    """
    Remove a request definition.
    """

    await collections.remove_item(collection_id, item_id)

    return Response(status_code=204)
