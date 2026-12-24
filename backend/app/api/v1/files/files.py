"""
File endpoints: list and search, create, upload, read, rename, move,
tag, bookmark, duplicate and archive.
"""

from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Query, Request, status as http

from app.api.deps import Files
from app.core.annotations.limits import MAX_QUERY_TAGS
from app.core.files.limits import DEFAULT_PAGE, MAX_NAME_INPUT_CHARS, MAX_PAGE, MAX_SEARCH_CHARS
from app.repositories import FileFilter
from app.schemas.files import FileCreate, FileDuplicate, FilePage, FileRead, FileUpdate, RedactedCopyRead


router = APIRouter(prefix='/files', tags=['files'])

Kind = Literal['markdown', 'text', 'image', 'pdf', 'archive', 'executable', 'binary']


def declared_size(request: Request) -> Optional[int]:
    """
    The Content-Length of a request, if it sent a valid one.
    """

    value = request.headers.get('content-length', '')

    return int(value) if value.isdigit() else None


@router.get('', response_model=FilePage)
async def list_files(
    files:       Files,
    folder_id:   Optional[int] = None,
    recursive:   bool = False,
    unfiled:     bool = False,
    state:       Literal['active', 'archived', 'trashed', 'all'] = 'active',
    kind:        Annotated[Optional[List[Kind]], Query(max_length=7)] = None,
    tag:         Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    pinned:      Optional[bool] = None,
    quarantined: Optional[bool] = None,
    actor:       Optional[Literal['user', 'agent']] = None,
    search:      Annotated[Optional[str], Query(max_length=MAX_SEARCH_CHARS)] = None,
    sort:        Literal['name', 'updated', 'created', 'size', 'kind'] = 'name',
    order:       Literal['asc', 'desc'] = 'asc',
    offset:      int = Query(default=0, ge=0),
    limit:       int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> FilePage:
    """
    A page of files with `total` matches. `folder_id` (with `recursive`)
    or `unfiled`, `state` (`active` by default, `archived`, `trashed`,
    or `all` for everything outside the trash), repeated `kind` and `tag`
    (any of), `pinned`, `quarantined`, `actor` and `search` (words in the
    name) all must hold.
    """

    criteria = FileFilter(
        unfiled     = unfiled,
        state       = state,
        kinds       = list(kind or []),
        tag_ids     = tag or [],
        pinned      = pinned,
        quarantined = quarantined,
        actor       = actor,
        sort        = sort,
        descending  = order == 'desc',
        offset      = offset,
        limit       = limit,
    )

    return await files.files.list(criteria, folder_id, recursive, search)


@router.post('', response_model=FileRead, status_code=http.HTTP_201_CREATED)
async def create_file(payload: FileCreate, files: Files) -> FileRead:
    """
    Create a text file from `text`, by `name` (in `folder_id`) or by a
    relative `path` through existing folders. A Markdown file of at most
    1 MiB is a research note. Announces `file.updated` (created).
    """

    return await files.files.create(payload)


@router.post('/upload', response_model=FileRead, status_code=http.HTTP_201_CREATED)
async def upload_file(
    request:   Request,
    files:     Files,
    name:      Annotated[Optional[str], Query(max_length=MAX_NAME_INPUT_CHARS)] = None,
    path:      Annotated[Optional[str], Query(max_length=MAX_NAME_INPUT_CHARS * 4)] = None,
    folder_id: Optional[int] = None,
) -> FileRead:
    """
    Upload one file: the request body is the raw content
    (`Content-Type: application/octet-stream`), streamed to storage and
    refused with 413 past the file limit or the workspace's quota. Name it
    with `name` (in `folder_id`) or `path`. The type is read from the
    bytes; executables are quarantined.
    """

    return await files.files.upload(name, folder_id, request.stream(), declared_size(request), path)


@router.get('/{file_id}', response_model=FileRead)
async def get_file(file_id: int, files: Files) -> FileRead:
    """
    One file's metadata: type, size, SHA-256, revision, version, flags,
    provenance and lifecycle state.
    """

    return await files.files.get(file_id)


@router.patch('/{file_id}', response_model=FileRead)
async def update_file(file_id: int, payload: FileUpdate, files: Files) -> FileRead:
    """
    Rename, move (`folder_id: null` for the top level), tag or bookmark a
    file. References use the id, so they survive renames and moves.
    """

    return await files.files.update(file_id, payload)


@router.post('/{file_id}/duplicate', response_model=FileRead, status_code=http.HTTP_201_CREATED)
async def duplicate_file(file_id: int, files: Files, payload: Optional[FileDuplicate] = None) -> FileRead:
    """
    Copy a file (`<name> copy` by default, the body is optional); stored
    content is shared, not copied.
    """

    return await files.files.duplicate(file_id, payload or FileDuplicate())


@router.post('/{file_id}/redacted-copy', response_model=RedactedCopyRead, status_code=http.HTTP_201_CREATED)
async def redacted_copy(file_id: int, files: Files) -> RedactedCopyRead:
    """
    Copy a text file with credentials masked, next to the original; the
    original is not changed.
    """

    return await files.redaction.redacted_copy(file_id)


@router.post('/{file_id}/archive', response_model=FileRead)
async def archive_file(file_id: int, files: Files) -> FileRead:
    """
    Archive a file: left out of default lists, still readable.
    """

    return await files.files.archive(file_id, True)


@router.post('/{file_id}/unarchive', response_model=FileRead)
async def unarchive_file(file_id: int, files: Files) -> FileRead:
    """
    Bring an archived file back to the default lists.
    """

    return await files.files.archive(file_id, False)
