"""
Bridge handshake, conversations and messages.
"""

from typing import Optional

from fastapi import APIRouter, Header, Query, Request, Response, status

from app.api.v1.bridge.deps import Bridge, Caller, address_of
from app.core.bridge.protocol import DEFAULT_PAGE, MAX_IDEMPOTENCY_KEY, MAX_PAGE
from app.core.exceptions import InvalidValueError
from app.schemas.bridge import (
    ConversationCreate,
    ConversationPage,
    ConversationRead,
    ConversationUpdate,
    Hello,
    HelloRead,
    MessageCreate,
    MessagePage,
    MessageRead,
)


router = APIRouter(prefix='/bridge', tags=['bridge'])


@router.post('/hello', response_model=HelloRead)
async def hello(payload: Hello, request: Request, caller: Caller, bridge: Bridge) -> HelloRead:
    """
    Negotiate the protocol (426 with the supported versions otherwise),
    register the agent and mark it connected.
    """

    return await bridge.hello.hello(caller, payload, address_of(request))


@router.get('/conversations', response_model=ConversationPage)
async def list_conversations(
    caller:   Caller,
    bridge:   Bridge,
    search:   Optional[str] = Query(default=None, max_length=200),
    pinned:   Optional[bool] = None,
    archived: bool = False,
    offset:   int = Query(default=0, ge=0),
    limit:    int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> ConversationPage:
    """
    Conversations of a workspace, pinned first then by recent activity; an
    agent sees only its own.
    """

    return await bridge.conversations.page(caller, search, pinned, archived, offset, limit)


@router.post('/conversations', response_model=ConversationRead, status_code=status.HTTP_201_CREATED)
async def create_conversation(payload: ConversationCreate, caller: Caller, bridge: Bridge) -> ConversationRead:
    """
    Open a conversation.
    """

    return await bridge.conversations.create(caller, payload)


@router.get('/conversations/{conversation_id}', response_model=ConversationRead)
async def get_conversation(conversation_id: int, caller: Caller, bridge: Bridge) -> ConversationRead:
    """
    One conversation.
    """

    return await bridge.conversations.get(caller, conversation_id)


@router.patch('/conversations/{conversation_id}', response_model=ConversationRead)
async def update_conversation(conversation_id: int, payload: ConversationUpdate, caller: Caller, bridge: Bridge) -> ConversationRead:
    """
    Rename, pin, archive or restore, or switch context sharing (user only).
    """

    return await bridge.conversations.update(caller, conversation_id, payload)


@router.get('/conversations/{conversation_id}/messages', response_model=MessagePage)
async def list_messages(
    conversation_id: int,
    caller:          Caller,
    bridge:          Bridge,
    after_seq:       int = Query(default=0, ge=0),
    limit:           int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> MessagePage:
    """
    Messages after a sequence number, in order. For the recipient agent,
    queued messages returned here become delivered.
    """

    return await bridge.messages.page(caller, conversation_id, after_seq, limit)


@router.post('/conversations/{conversation_id}/messages', response_model=MessageRead, status_code=status.HTTP_201_CREATED)
async def send_message(
    conversation_id: int,
    payload:         MessageCreate,
    caller:          Caller,
    bridge:          Bridge,
    response:        Response,
    idempotency_key: Optional[str] = Header(default=None, alias='Idempotency-Key'),
) -> MessageRead:
    """
    Send a message; `Idempotency-Key` is required. Repeating a send with
    the same key answers `200` with the original message.
    """

    key = (idempotency_key or '').strip()

    if not key or len(key) > MAX_IDEMPOTENCY_KEY:
        raise InvalidValueError(f'Send an Idempotency-Key header of 1 to {MAX_IDEMPOTENCY_KEY} characters', details={'header': 'Idempotency-Key'})

    message, created = await bridge.messages.send(caller, conversation_id, payload, key)

    if not created:
        response.status_code = status.HTTP_200_OK

    return message
