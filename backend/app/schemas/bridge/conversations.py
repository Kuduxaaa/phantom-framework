"""
Bridge conversation schemas.

Request bodies of the Bridge ignore unknown fields (forward compatible
clients), which includes any `sender`, `actor` or `created_by` a client
sends: identity always comes from the authenticated principal.
"""

from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.core.bridge.protocol import MAX_TITLE
from app.schemas.connections import Instant
from app.schemas.providers import MODEL_PATTERN


class BridgeBody(BaseModel):
    """
    Base of Bridge request bodies: unknown fields are ignored. Text is
    kept exactly as sent (streamed pieces and Markdown depend on their
    whitespace).
    """

    model_config = ConfigDict(extra='ignore')


class Participant(BaseModel):
    """
    Who wrote something or took part: the user, an agent (public id), a
    provider (Phase D) or the system.
    """

    kind:     Literal['user', 'agent', 'provider', 'system']
    agent_id: Optional[str] = None


class ConversationCreate(BridgeBody):
    """
    A new conversation. The user names the agent (public id) or the
    provider it is with; an agent's conversation is always with itself.
    `share_context` defaults to on for the user's conversations and off
    for those an agent opens. With a provider agent, `model` overrides
    the provider's default and `confirm_sharing` records that the user
    saw and confirmed what will be shared, and `bypass_approvals` (the
    user's choice only) runs its calls without asking; left out, it is on
    for a provider with full access.
    """

    vault_id:         int = Field(ge=1)
    title:            Optional[str] = Field(default=None, max_length=MAX_TITLE)
    agent_id:         Optional[str] = Field(default=None, max_length=24)
    provider_id:      Optional[str] = Field(default=None, max_length=64)
    share_context:    Optional[bool] = None
    model:            Optional[str] = Field(default=None, pattern=MODEL_PATTERN)
    confirm_sharing:  bool = False
    bypass_approvals: Optional[bool] = None


class ConversationUpdate(BridgeBody):
    """
    Changes to a conversation (user only); omitted fields keep their value.
    """

    title:            Optional[str] = Field(default=None, min_length=1, max_length=MAX_TITLE)
    pinned:           Optional[bool] = None
    archived:         Optional[bool] = None
    share_context:    Optional[bool] = None
    model:            Optional[str] = Field(default=None, pattern=MODEL_PATTERN)
    confirm_sharing:  Optional[bool] = None
    allowed_tools:    Optional[List[str]] = Field(default=None, max_length=300)
    bypass_approvals: Optional[bool] = None


class ConversationRead(BaseModel):
    """
    A conversation.
    """

    id:                   int
    vault_id:             int
    title:                str
    agent_id:             Optional[str]
    provider_id:          Optional[str]
    pinned:               bool
    archived_at:          Instant
    share_context:        bool
    model:                Optional[str] = None
    sharing_confirmed_at: Instant = None
    allowed_tools:        Optional[List[str]] = None
    bypass_approvals:     bool = False
    team_run_id:          Optional[int] = None
    scan_id:              Optional[int] = None
    parent_id:            Optional[int] = None
    created_by:           Participant
    created_at:           Instant
    updated_at:           Instant
    last_seq:             int
    last_event_id:        Optional[int]
    last_message_at:      Instant


class ConversationPage(BaseModel):
    """
    A page of conversations; `next_offset` continues it.
    """

    items:       List[ConversationRead]
    next_offset: Optional[int] = None
