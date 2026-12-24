"""
Bridge handshake, event and workspace context schemas.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.bridge.conversations import BridgeBody
from app.schemas.connections import Grants, Instant


class ClientInfo(BaseModel):
    """
    What a client says about itself (stored as declared, never trusted).
    """

    name:    str = Field(min_length=1, max_length=160)
    version: Optional[str] = Field(default=None, max_length=64)


class Hello(BridgeBody):
    """
    The handshake.
    """

    protocol:     str = Field(min_length=1, max_length=16)
    client:       ClientInfo
    capabilities: List[str] = Field(default_factory=list, max_length=32)


class HelloRead(BaseModel):
    """
    The handshake answer: identity, what the token grants, what the server supports and where the event log stands.
    """

    agent_id:            str
    protocol:            str
    granted:             Grants
    server_capabilities: List[str]
    resume_after:        int
    oldest_event_id:     int
    heartbeat_seconds:   float
    lease_seconds:       int


class EventRead(BaseModel):
    """
    One stored event, as the poll answer and the SSE `data` carry it.
    """

    id:              int
    type:            str
    conversation_id: Optional[int]
    created_at:      Instant
    data:            Dict[str, Any]


class PollRead(BaseModel):
    """
    The long-poll answer. `reset` is true when the cursor is older than
    the oldest kept event: refetch state, then continue from `cursor`.
    """

    events: List[EventRead]
    cursor: int
    reset:  bool = False


class ContextRead(BaseModel):
    """
    The workspace context one reader may see. `context` is null when
    nothing was published, the reader may not reach the workspace, or the
    conversation does not share context (`shared: false`).
    """

    window:       Optional[str]
    version:      int
    updated_at:   Instant
    shared:       bool
    untrusted:    bool = True
    redacted:     bool
    notice:       str
    context:      Optional[Dict[str, Any]]
