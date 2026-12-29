"""
Agent Bridge API schemas (`docs/agents/bridge-protocol.md`).

| Module | Concern |
|---|---|
| `conversations` | Bridge body base, participants, conversations |
| `messages` | Messages, acknowledgements, streaming |
| `tasks` | Tasks, leases, approvals |
| `events` | Handshake, events, polling, workspace context |
"""

from app.schemas.bridge.conversations import (
    BridgeBody,
    ConversationCreate,
    ConversationPage,
    ConversationRead,
    ConversationUpdate,
    Participant,
)
from app.schemas.bridge.events import ClientInfo, ContextRead, EventRead, Hello, HelloRead, PollRead
from app.schemas.bridge.messages import (
    DeltaCreate,
    DeltaRead,
    MessageAck,
    MessageAcked,
    MessageCreate,
    MessageEdit,
    MessageFail,
    MessageFinalize,
    MessagePage,
    MessageRead,
)
from app.schemas.bridge.tasks import (
    ApprovalCreate,
    ApprovalDecision,
    ApprovalRead,
    TaskClaim,
    TaskClaimed,
    TaskComplete,
    TaskCreate,
    TaskError,
    TaskFail,
    TaskProgress,
    TaskRead,
)


__all__ = [
    'ApprovalCreate',
    'ApprovalDecision',
    'ApprovalRead',
    'BridgeBody',
    'ClientInfo',
    'ContextRead',
    'ConversationCreate',
    'ConversationPage',
    'ConversationRead',
    'ConversationUpdate',
    'DeltaCreate',
    'DeltaRead',
    'EventRead',
    'Hello',
    'HelloRead',
    'MessageAck',
    'MessageAcked',
    'MessageCreate',
    'MessageEdit',
    'MessageFail',
    'MessageFinalize',
    'MessagePage',
    'MessageRead',
    'Participant',
    'PollRead',
    'TaskClaim',
    'TaskClaimed',
    'TaskComplete',
    'TaskCreate',
    'TaskError',
    'TaskFail',
    'TaskProgress',
    'TaskRead',
]
