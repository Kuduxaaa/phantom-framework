"""
Repeater tab endpoints (`docs/guides/repeater.md`): the tab strip of a workspace.

`/tabs/reorder` is declared before `/tabs/{tab_id}` so it is not read as
an id.
"""

from typing import List

from fastapi import APIRouter, Query, Response, status as http

from app.api.deps import Repeater
from app.core.repeater.limits import DEFAULT_CLOSED_LIST, MAX_CLOSED_LIST
from app.schemas.repeater import TabCreate, TabRead, TabReorder, TabSummary, TabUpdate


router = APIRouter(prefix='/repeater/tabs', tags=['repeater'])


@router.get('', response_model=List[TabSummary])
async def list_tabs(
    repeater: Repeater,
    closed:   bool = False,
    limit:    int = Query(default=DEFAULT_CLOSED_LIST, ge=1, le=MAX_CLOSED_LIST),
) -> List[TabSummary]:
    """
    The open tabs in order, or (`closed=true`) the most recently closed
    tabs, newest first, at most `limit`.
    """

    return await repeater.tabs.list(closed, limit)


@router.post('', response_model=TabRead, status_code=http.HTTP_201_CREATED)
async def create_tab(payload: TabCreate, repeater: Repeater) -> TabRead:
    """
    Open a tab: empty, from a flow in history (`flow_id`) or from raw
    text. Announces `repeater.updated` (created).
    """

    return await repeater.tabs.create(payload)


@router.post('/reorder', response_model=List[TabSummary])
async def reorder_tabs(payload: TabReorder, repeater: Repeater) -> List[TabSummary]:
    """
    Put the open tabs in a new order; `ids` lists every open tab once.
    """

    return await repeater.tabs.reorder(payload.ids)


@router.get('/{tab_id}', response_model=TabRead)
async def get_tab(tab_id: int, repeater: Repeater) -> TabRead:
    """
    One tab with its draft, target and settings.
    """

    return await repeater.tabs.get(tab_id)


@router.patch('/{tab_id}', response_model=TabRead)
async def update_tab(tab_id: int, payload: TabUpdate, repeater: Repeater) -> TabRead:
    """
    Rename a tab, change its draft, target, settings or note, or move it
    (`position`).
    """

    return await repeater.tabs.update(tab_id, payload)


@router.delete('/{tab_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_tab(tab_id: int, repeater: Repeater) -> Response:
    """
    Delete a tab and its send history; the flows it recorded stay in
    history.
    """

    await repeater.tabs.delete(tab_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)


@router.post('/{tab_id}/duplicate', response_model=TabRead, status_code=http.HTTP_201_CREATED)
async def duplicate_tab(tab_id: int, repeater: Repeater) -> TabRead:
    """
    Open a copy of a tab right after it (without its send history).
    """

    return await repeater.tabs.duplicate(tab_id)


@router.post('/{tab_id}/close', response_model=TabRead)
async def close_tab(tab_id: int, repeater: Repeater) -> TabRead:
    """
    Close a tab, keeping it for reopening; a send in flight is cancelled.
    """

    return await repeater.tabs.close(tab_id)


@router.post('/{tab_id}/reopen', response_model=TabRead)
async def reopen_tab(tab_id: int, repeater: Repeater) -> TabRead:
    """
    Reopen a closed tab at the end of the strip.
    """

    return await repeater.tabs.reopen(tab_id)
