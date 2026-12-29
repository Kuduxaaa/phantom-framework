"""
The Bridge protocol vocabulary (`docs/agents/bridge-protocol.md`): versions,
capabilities, message types and delivery states, event types and bounds.

Every value is stored as its string, so a new type is a code change only.
"""

from enum import Enum
from typing import FrozenSet, Tuple


PROTOCOL_VERSIONS: Tuple[str, ...] = ('1',)

SERVER_CAPABILITIES: Tuple[str, ...] = ('messages', 'tasks', 'streaming', 'approvals', 'polling', 'context')

MAX_CONTENT = 64_000

MAX_REFS = 50

MAX_TITLE = 200

MAX_IDEMPOTENCY_KEY = 128

MAX_INSTRUCTIONS = 20_000

MAX_DELTA = 16_000

MAX_PAGE = 200

DEFAULT_PAGE = 50

MAX_POLL_WAIT = 25

MAX_LEASE_SECONDS = 3600

DEFAULT_MAX_ATTEMPTS = 3


class SenderKind(str, Enum):
    """
    Who wrote a message.
    """

    USER     = 'user'
    AGENT    = 'agent'
    PROVIDER = 'provider'
    SYSTEM   = 'system'


class MessageType(str, Enum):
    """
    What a message is. `reasoning` is a model provider's visible thinking,
    streamed before its answer; only provider runtimes write it.
    """

    TEXT             = 'text'
    TOOL_CALL         = 'tool_call'
    TOOL_RESULT       = 'tool_result'
    PROGRESS          = 'progress'
    ERROR             = 'error'
    APPROVAL_REQUEST  = 'approval_request'
    APPROVAL_RESPONSE = 'approval_response'
    ATTACHMENT        = 'attachment'
    REASONING         = 'reasoning'


class Delivery(str, Enum):
    """
    Where a message is on its way to its recipient.
    """

    QUEUED    = 'queued'
    DELIVERED = 'delivered'
    FAILED    = 'failed'


USER_TYPES: FrozenSet[MessageType] = frozenset({MessageType.TEXT, MessageType.ATTACHMENT})

AGENT_TYPES: FrozenSet[MessageType] = frozenset({
    MessageType.TEXT,
    MessageType.TOOL_CALL,
    MessageType.TOOL_RESULT,
    MessageType.PROGRESS,
    MessageType.ERROR,
    MessageType.ATTACHMENT,
})


class EventType(str, Enum):
    """
    Bridge event types. `message.delta` and `context.updated` are
    ephemeral (never stored, no id); every other type is stored in
    `agent_events` in the transaction of the change.
    """

    CONVERSATION_CREATED = 'conversation.created'
    CONVERSATION_UPDATED = 'conversation.updated'
    MESSAGE_CREATED      = 'message.created'
    MESSAGE_DELIVERED    = 'message.delivered'
    MESSAGE_FAILED       = 'message.failed'
    MESSAGE_RETRIED      = 'message.retried'
    MESSAGE_EDITED       = 'message.edited'
    MESSAGE_COMPLETED    = 'message.completed'
    MESSAGE_DELTA        = 'message.delta'
    TASK_UPDATED         = 'task.updated'
    APPROVAL_REQUESTED   = 'approval.requested'
    APPROVAL_DECIDED     = 'approval.decided'
    AGENT_STATUS         = 'agent.status'
    CONTEXT_UPDATED      = 'context.updated'
    STREAM_RESET         = 'stream.reset'
    STREAM_CLOSED        = 'stream.closed'


UI_TYPES = {
    'conversation': 'bridge.conversation',
    'message':      'bridge.message',
    'task':         'bridge.task',
    'approval':     'bridge.approval',
    'agent':        'agent.status',
    'delta':        'bridge.delta',
    'context':      'context.updated',
}
"""
The type a Bridge event is forwarded under on the interface's WebSocket,
by the event type's prefix (`agent.status` and `context.updated` keep
their name).
"""


def ui_type(event_type: str) -> str:
    """
    The WebSocket type of a Bridge event.

    Args:
        event_type: Bridge event type.

    Returns:
        `bridge.message`, `bridge.task`, ... for the interface.
    """

    if event_type == EventType.MESSAGE_DELTA.value:
        return UI_TYPES['delta']

    return UI_TYPES.get(event_type.split('.', 1)[0], f'bridge.{event_type}')
