"""
Attack result endpoints: keyset pages, single results, saving to history
and exports (`docs/guides/intruder.md`).

`/results/export` is declared before `/results/{index}` so it is not read
as an index.
"""

from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Path, Query, status as http
from fastapi.responses import StreamingResponse

from app.api.deps import Intruder
from app.core.intruder.limits import PAGE_DEFAULT, PAGE_MAX, SEARCH_MAX
from app.repositories import ResultFilter
from app.schemas.intruder import ResultDetail, ResultPage, ResultSort, SortOrder
from app.schemas.proxy import FlowDetail


router = APIRouter(prefix='/vaults/{vault_id}/attacks/{attack_id}/results', tags=['intruder'])

Statuses = Annotated[Optional[List[int]], Query(max_length=50, description='Status codes; 0 = no response.')]

Search = Annotated[Optional[str], Query(max_length=SEARCH_MAX, description='Case-insensitive substring of the payloads.')]


def result_filter(
    sort:    ResultSort,
    order:   SortOrder,
    status:  Optional[List[int]],
    matched: Optional[bool],
    error:   Optional[bool],
    search:  Optional[str],
    limit:   int = PAGE_DEFAULT,
) -> ResultFilter:
    """
    Result criteria from query parameters.
    """

    return ResultFilter(
        sort     = sort,
        order    = order,
        limit    = limit,
        statuses = status or [],
        matched  = matched,
        error    = error,
        search   = search or None,
    )


@router.get('', response_model=ResultPage)
async def list_results(
    vault_id:  int,
    attack_id: int,
    intruder:  Intruder,
    after:     Optional[str] = Query(default=None, max_length=64),
    cursor:    Optional[str] = Query(default=None, max_length=64),
    sort:      ResultSort = 'index',
    order:     SortOrder = 'asc',
    limit:     int = Query(default=PAGE_DEFAULT, ge=1, le=PAGE_MAX),
    status:    Statuses = None,
    matched:   Optional[bool] = None,
    error:     Optional[bool] = None,
    search:    Search = None,
) -> ResultPage:
    """
    Page through results sorted by `index`, `status`, `length`, `time` or
    `distance` (how far the response is from the baseline; `order` asc or
    desc). Filters: repeated `status`, `matched`, `error` and `search` in
    the payloads. Pass `next_cursor` back as `cursor` (or `after`, its
    older name).
    """

    criteria = result_filter(sort, order, status, matched, error, search, limit)

    return await intruder.results.page(vault_id, attack_id, criteria, cursor or after)


@router.get('/export', response_class=StreamingResponse)
async def export_results(
    vault_id:  int,
    attack_id: int,
    intruder:  Intruder,
    format:    Literal['csv', 'jsonl'] = 'csv',
    sort:      ResultSort = 'index',
    order:     SortOrder = 'asc',
    status:    Statuses = None,
    matched:   Optional[bool] = None,
    error:     Optional[bool] = None,
    search:    Search = None,
    reveal:    Optional[bool] = None,
) -> StreamingResponse:
    """
    Download the results table as CSV or JSON lines, filtered and sorted
    like the list. The export redaction policy applies: payloads, URLs and
    errors are masked by default, `ask` needs `reveal=true|false` (409
    without it), and a policy that always redacts refuses `reveal=true`.
    """

    criteria = result_filter(sort, order, status, matched, error, search)
    export = await intruder.exports.export(vault_id, attack_id, criteria, format, reveal)

    async def body():
        """
        Encode the chunks.
        """

        async for chunk in export.chunks:
            yield chunk.encode('utf-8')

    return StreamingResponse(
        body(),
        media_type = export.media_type,
        headers    = {
            'Content-Disposition':    f'attachment; filename="{export.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
        },
    )


@router.get('/original', response_model=ResultDetail)
async def get_original(vault_id: int, attack_id: int, intruder: Intruder) -> ResultDetail:
    """
    The baseline ("Original") request: the template with its base values,
    sent when the attack started. 404 when the attack has no baseline.
    """

    return await intruder.results.original(vault_id, attack_id)


@router.get('/{index}', response_model=ResultDetail)
async def get_result(vault_id: int, attack_id: int, intruder: Intruder, index: int = Path(ge=0)) -> ResultDetail:
    """
    One result with the request sent and the response received.
    """

    return await intruder.results.detail(vault_id, attack_id, index)


@router.post('/{index}/save', response_model=FlowDetail, status_code=http.HTTP_201_CREATED)
async def save_result(vault_id: int, attack_id: int, intruder: Intruder, index: int = Path(ge=0)) -> FlowDetail:
    """
    Save a result to history as a flow (`source = intruder`); announces
    `proxy.flow`. 409 when the request was never sent.
    """

    return await intruder.results.save(vault_id, attack_id, index)
