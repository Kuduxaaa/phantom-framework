"""
HAR export and import of HTTP history (`docs/guides/proxy/har.md`).

Registered before the proxy router, so `/flows/export.har` is not read
as a flow id.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, File, Query, Request, UploadFile
from fastapi.responses import StreamingResponse

from app.api.deps import ContainerDep, HarExports, HarImports, SessionDep
from app.api.v1.plugins import user_only as plugins_user_only
from app.core.annotations.limits import MAX_QUERY_HOSTS, MAX_QUERY_METHODS, MAX_QUERY_TAGS, MAX_SEARCH_LENGTH
from app.core.har import check_size
from app.core.har.limits import MAX_EXPORT_IDS, MAX_HAR_BYTES, MAX_PREVIEW_ENTRIES
from app.repositories import FlowFilter
from app.schemas.annotations.view_query import Host as HostParam, Method as MethodParam, StatusClass
from app.schemas.har import HarImportResult
from app.schemas.finding_transfer import ExportReview
from app.services.har import HarImportOptions
from app.services.har.review import HarExportReview
from app.services.plugins import PluginCalls


router = APIRouter(tags=['proxy'])


@router.get('/flows/export.har/review', response_model=ExportReview)
async def review_har(
    session:      SessionDep,
    container:    ContainerDep,
    in_scope:     Optional[bool] = None,
    host:         Annotated[Optional[List[HostParam]], Query(max_length=MAX_QUERY_HOSTS)] = None,
    method:       Annotated[Optional[List[MethodParam]], Query(max_length=MAX_QUERY_METHODS)] = None,
    status_class: Annotated[Optional[List[StatusClass]], Query(max_length=5)] = None,
    search:       Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    tag:          Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    bookmarked:   Optional[bool] = None,
    view_id:      Optional[int] = None,
    ids:          Annotated[Optional[List[int]], Query(max_length=MAX_EXPORT_IDS)] = None,
) -> ExportReview:
    """
    The credentials a HAR export with these filters would carry, by kind
    and part, with the requests holding them (at most 5,000 requests
    read); nothing is exported.
    """

    criteria = FlowFilter(
        in_scope       = in_scope,
        hosts          = host or [],
        methods        = method or [],
        status_classes = status_class or [],
        search         = search,
        tag_ids        = tag or [],
        bookmarked     = bookmarked,
        view_id        = view_id,
        ids            = ids or [],
    )

    return await HarExportReview(session, container.bus).review(criteria)


@router.get('/flows/export.har', response_class=StreamingResponse)
async def export_har(
    exports:      HarExports,
    in_scope:     Optional[bool] = None,
    host:         Annotated[Optional[List[HostParam]], Query(max_length=MAX_QUERY_HOSTS)] = None,
    method:       Annotated[Optional[List[MethodParam]], Query(max_length=MAX_QUERY_METHODS)] = None,
    status_class: Annotated[Optional[List[StatusClass]], Query(max_length=5)] = None,
    search:       Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    tag:          Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    bookmarked:   Optional[bool] = None,
    view_id:      Optional[int] = None,
    ids:          Annotated[Optional[List[int]], Query(max_length=MAX_EXPORT_IDS)] = None,
    decoded:      bool = True,
    reveal:       Optional[bool] = None,
) -> StreamingResponse:
    """
    Download matching flows as a HAR 1.2 file, oldest first, streamed.

    Takes the filters of `GET /flows` (all must hold), or `ids` to export
    a selection; unknown ids are ignored. At most 50,000 flows per
    export (422 above). Bodies are decoded unless `decoded=false`, which
    writes the stored bytes (base64 when coded).

    The export redaction policy applies exactly as for body downloads:
    credentials are masked by default, `ask` needs `reveal=true|false`
    (409 without it), and a policy that always redacts refuses
    `reveal=true` (403). `X-Phantom-Redacted` and `X-Phantom-Entries`
    describe the file.
    """

    criteria = FlowFilter(
        in_scope       = in_scope,
        hosts          = host or [],
        methods        = method or [],
        status_classes = status_class or [],
        search         = search,
        tag_ids        = tag or [],
        bookmarked     = bookmarked,
        view_id        = view_id,
        ids            = ids or [],
    )

    export = await exports.export(criteria, decoded, reveal)

    async def body():
        """
        Encode the document chunks.
        """

        async for chunk in export.chunks:
            yield chunk.encode('utf-8')

    return StreamingResponse(
        body(),
        media_type = 'application/json; charset=utf-8',
        headers    = {
            'Content-Disposition':    f'attachment; filename="{export.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
            'X-Phantom-Entries':      str(export.count),
        },
    )


@router.post('/flows/import', response_model=HarImportResult)
async def import_har(
    request:       Request,
    imports:       HarImports,
    session:       SessionDep,
    container:     ContainerDep,
    file:          Annotated[UploadFile, File(description='HAR file (JSON), at most 50 MiB.')],
    dry_run:       bool = False,
    in_scope_only: bool = False,
    preview:       int = Query(default=20, ge=0, le=MAX_PREVIEW_ENTRIES),
    plugin:        Optional[str] = Query(default=None, max_length=60),
    importer:      Optional[str] = Query(default=None, max_length=40),
) -> HarImportResult:
    """
    Import a HAR file into the workspace's history (multipart field `file`).

    `dry_run=true` checks the file and returns the counts and the first
    `preview` entry summaries without storing anything. Invalid entries
    are skipped with a reason; a file that is not HAR, too large or has
    too many entries is refused with 422. Flows are stored with
    `source: import`, their original time stamps, `in_scope` from the
    workspace's scope now, and the import's `batch` id; `in_scope_only`
    skips the rest. One `proxy.imported` event announces the import.

    `plugin` and `importer` read the file with a plugin importer instead
    (user only): its entries then go through exactly these checks.
    """

    if file.size is not None:
        check_size(file.size)

    data = await file.read(MAX_HAR_BYTES + 1)

    if plugin:
        plugins_user_only(request)
        check_size(len(data))
        data = await PluginCalls(session, container.settings.PLUGINS_DIR).har(plugin, importer or '', file.filename or 'upload', data)

    options = HarImportOptions(dry_run=dry_run, in_scope_only=in_scope_only, preview=preview)

    return await imports.run(data, options)
