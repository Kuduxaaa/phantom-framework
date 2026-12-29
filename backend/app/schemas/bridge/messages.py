"""
Bridge message schemas.
"""

from typing import List, Optional

from pydantic import BaseModel, Field

from app.core.bridge.protocol import MAX_CONTENT, MAX_DELTA, MAX_PAGE, MAX_REFS, Delivery, MessageType
from app.core.bridge.refs import Ref
from app.schemas.bridge.conversations import BridgeBody, Participant
from app.schemas.connections import Instant


class MessageCreate(BridgeBody):
    """
    A new message. `streaming: true` stores it empty and open for
    deltas (`/messages/{id}/deltas`) until it is finalized. In a
    provider conversation, `share_sensitive` records that the user
    approved sending its sensitive references (user messages only).
    """

    type:            MessageType = MessageType.TEXT
    content:         str = Field(default='', max_length=MAX_CONTENT)
    refs:            List[Ref] = Field(default_factory=list, max_length=MAX_REFS)
    task_id:         Optional[int] = Field(default=None, ge=1)
    streaming:       bool = False
    share_sensitive: bool = False


class MessageRead(BaseModel):
    """
    A message.
    """

    id:              int
    conversation_id: int
    seq:             int
    sender:          Participant
    type:            str
    content:         str
    refs:            List[dict]
    task_id:         Optional[int]
    delivery:        Delivery
    failed_reason:   Optional[str]
    streaming:       bool
    share_sensitive: bool = False
    attempts:        int
    created_at:      Instant
    delivered_at:    Instant
    failed_at:       Instant
    completed_at:    Instant


class MessagePage(BaseModel):
    """
    Messages after a sequence number; `next_after_seq` continues it.
    """

    items:          List[MessageRead]
    next_after_seq: int


class MessageAck(BridgeBody):
    """
    Messages the recipient received.
    """

    message_ids: List[int] = Field(min_length=1, max_length=MAX_PAGE)


class MessageAcked(BaseModel):
    """
    The messages that moved to delivered.
    """

    delivered: List[int]


class MessageFail(BridgeBody):
    """
    The recipient could not process a message.
    """

    reason: str = Field(default='rejected', min_length=1, max_length=64, pattern=r'^[a-z0-9_.-]+$')


class MessageEdit(BridgeBody):
    """
    New text for a message the user sent. Everything after the message
    is removed and the message is answered again.
    """

    content: str = Field(min_length=1, max_length=MAX_CONTENT)


class DeltaCreate(BridgeBody):
    """
    A piece of streamed text. `offset`, when given, must equal the length
    of the text streamed so far (otherwise `409 conflict`).
    """

    text:   str = Field(min_length=1, max_length=MAX_DELTA)
    offset: Optional[int] = Field(default=None, ge=0)


class DeltaRead(BaseModel):
    """
    Where a delta landed.
    """

    message_id: int
    offset:     int
    length:     int


class MessageFinalize(BridgeBody):
    """
    The end of a stream: the stored content is `content` when given,
    else the text streamed so far.
    """

    content: Optional[str] = Field(default=None, max_length=MAX_CONTENT)
