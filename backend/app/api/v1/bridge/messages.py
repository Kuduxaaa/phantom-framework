"""
Bridge message delivery and streaming.
"""

from fastapi import APIRouter

from app.api.v1.bridge.deps import Bridge, Caller
from app.schemas.bridge import DeltaCreate, DeltaRead, MessageAck, MessageAcked, MessageEdit, MessageFail, MessageFinalize, MessageRead


router = APIRouter(prefix='/bridge/messages', tags=['bridge'])


@router.post('/ack', response_model=MessageAcked)
async def ack_messages(payload: MessageAck, caller: Caller, bridge: Bridge) -> MessageAcked:
    """
    Acknowledge received messages (agents); queued ones become delivered.
    """

    return MessageAcked(delivered=await bridge.delivery.ack(caller, payload.message_ids))


@router.post('/{message_id}/fail', response_model=MessageRead)
async def fail_message(message_id: int, payload: MessageFail, caller: Caller, bridge: Bridge) -> MessageRead:
    """
    The recipient agent could not process a message.
    """

    return await bridge.delivery.fail(caller, message_id, payload.reason)


@router.post('/{message_id}/retry', response_model=MessageRead)
async def retry_message(message_id: int, caller: Caller, bridge: Bridge) -> MessageRead:
    """
    Queue a failed message of the user again (user only).
    """

    return await bridge.delivery.retry(caller, message_id)


@router.put('/{message_id}', response_model=MessageRead)
async def edit_message(message_id: int, payload: MessageEdit, caller: Caller, bridge: Bridge) -> MessageRead:
    """
    Change the text of a message the user sent to a model provider and
    go back to it: everything after it is removed and it is answered
    again (user only).
    """

    return await bridge.delivery.edit(caller, message_id, payload.content)


@router.post('/{message_id}/deltas', response_model=DeltaRead)
async def append_delta(message_id: int, payload: DeltaCreate, caller: Caller, bridge: Bridge) -> DeltaRead:
    """
    Stream text into the caller's open message (`message.delta`, not stored).
    """

    return await bridge.streams.append(caller, message_id, payload.text, payload.offset)


@router.post('/{message_id}/finalize', response_model=MessageRead)
async def finalize_message(message_id: int, payload: MessageFinalize, caller: Caller, bridge: Bridge) -> MessageRead:
    """
    End the caller's stream and store the message (`message.completed`).
    """

    return await bridge.streams.finalize(caller, message_id, payload.content)
