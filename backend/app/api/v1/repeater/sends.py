"""
Repeater send endpoints (`docs/guides/repeater.md`): send, cancel and the send
history of a tab.
"""

from typing import Optional

from fastapi import APIRouter, Body, Query

from app.api.deps import Repeater
from app.core.repeater.limits import DEFAULT_SEND_PAGE, MAX_SEND_PAGE
from app.schemas.repeater import CancelResult, SendPage, SendRead, SendRequest, SendResult, SendUpdate, TabRead


router = APIRouter(prefix='/repeater/tabs/{tab_id}', tags=['repeater'])


@router.post('/send', response_model=SendResult)
async def send_tab(tab_id: int, repeater: Repeater, payload: Optional[SendRequest] = Body(default=None)) -> SendResult:
    """
    Send the tab's draft (after saving the draft changes given, if any)
    through the replay path: scope, Host header, upstream TLS policy.
    The response arrives when the send ends; network errors are in the
    send and the flow, not an HTTP error. 422 `out_of_scope` (nothing
    sent) or invalid request, 409 closed or already sending.
    """

    return await repeater.sender.send(tab_id, payload)


@router.post('/cancel', response_model=CancelResult)
async def cancel_send(tab_id: int, repeater: Repeater) -> CancelResult:
    """
    Cancel the tab's send in flight; it is recorded as `cancelled`.
    """

    return await repeater.sender.cancel(tab_id)


@router.get('/sends', response_model=SendPage)
async def list_sends(
    tab_id:    int,
    repeater:  Repeater,
    before_id: Optional[int] = Query(default=None, ge=1),
    limit:     int = Query(default=DEFAULT_SEND_PAGE, ge=1, le=MAX_SEND_PAGE),
) -> SendPage:
    """
    The tab's sends, newest first; pass `next_before_id` back as
    `before_id`.
    """

    return await repeater.history.page(tab_id, before_id, limit)


@router.get('/sends/{send_id}', response_model=SendRead)
async def get_send(tab_id: int, send_id: int, repeater: Repeater) -> SendRead:
    """
    One send with the exact request revision it sent.
    """

    return await repeater.history.get(tab_id, send_id)


@router.patch('/sends/{send_id}', response_model=SendRead)
async def update_send(tab_id: int, send_id: int, payload: SendUpdate, repeater: Repeater) -> SendRead:
    """
    Set or clear the note of a send.
    """

    return await repeater.history.update(tab_id, send_id, payload)


@router.post('/sends/{send_id}/restore', response_model=TabRead)
async def restore_send(tab_id: int, send_id: int, repeater: Repeater) -> TabRead:
    """
    Make a send's request revision the tab's draft.
    """

    return await repeater.history.restore(tab_id, send_id)
