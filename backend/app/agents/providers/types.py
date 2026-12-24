"""
The internal format every adapter speaks (`docs/agents/model-providers.md`,
"Adapters").

A conversation is a list of `ChatMessage` (roles `user`, `assistant`,
`tool`); an assistant message may carry `ToolCall`s, and a `tool` message
answers one of them by id. Tools are offered as `ToolSpec` (name,
description, JSON Schema). Streaming yields `StreamEvent`s: text deltas,
complete tool calls, usage, done, or an error with a stable code.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Tuple, Union


Role = Literal['user', 'assistant', 'tool']

ErrorCode = Literal['auth', 'rate_limit', 'unavailable', 'invalid_model', 'context_exceeded', 'interrupted', 'bad_request']

ERROR_CODES: Tuple[str, ...] = ('auth', 'rate_limit', 'unavailable', 'invalid_model', 'context_exceeded', 'interrupted', 'bad_request')


@dataclass(frozen=True)
class ToolCall:
    """
    One function the model asked for.

    Attributes:
        id: Call id (provider-issued, or generated when the provider has none).
        name: Function name.
        arguments: Parsed arguments.
    """

    id:        str
    name:      str
    arguments: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChatMessage:
    """
    One message of the conversation sent to a model.

    Attributes:
        role: `user`, `assistant` or `tool`.
        text: Text content.
        tool_calls: Calls an assistant message made.
        tool_call_id: The call a `tool` message answers.
        name: Function name of a `tool` message.
    """

    role:         Role
    text:         str = ''
    tool_calls:   Tuple[ToolCall, ...] = ()
    tool_call_id: Optional[str] = None
    name:         Optional[str] = None


@dataclass(frozen=True)
class ToolSpec:
    """
    A function offered to the model.

    Attributes:
        name: Function name.
        description: What it does.
        parameters: JSON Schema of its arguments (an object).
    """

    name:        str
    description: str
    parameters:  Dict[str, Any]


@dataclass(frozen=True)
class ChatRequest:
    """
    One request to a model.

    Attributes:
        model: Model id.
        system: System framing.
        messages: The conversation.
        tools: Functions offered.
        max_tokens: Output bound.
    """

    model:      str
    system:     str
    messages:   Tuple[ChatMessage, ...]
    tools:      Tuple[ToolSpec, ...] = ()
    max_tokens: int = 2048


@dataclass(frozen=True)
class TextDelta:
    """
    A piece of the answer's text.
    """

    text: str


@dataclass(frozen=True)
class ReasoningDelta:
    """
    A piece of the model's visible reasoning (`reasoning_content` of
    DeepSeek and compatible servers, Anthropic thinking, Gemini thoughts):
    streamed to the interface as it arrives, never part of the answer or
    of the history sent back to the model.
    """

    text: str


@dataclass(frozen=True)
class ToolCallEvent:
    """
    A complete tool call (arguments assembled).
    """

    call: ToolCall


@dataclass(frozen=True)
class UsageEvent:
    """
    Token usage as the provider reported it.
    """

    input_tokens:  int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class DoneEvent:
    """
    The end of the answer.

    Attributes:
        reason: Why it stopped (`stop`, `tool_calls`, `length`, ...).
    """

    reason: str = 'stop'


@dataclass(frozen=True)
class ErrorEvent:
    """
    The answer failed.

    Attributes:
        code: Stable error code (`ERROR_CODES`).
        message: What happened, safe to show (never a credential).
        retry_after: Seconds the provider asked to wait, if any.
        transient: A passing failure that a retry may fix.
    """

    code:        str
    message:     str
    retry_after: Optional[float] = None
    transient:   bool = False


StreamEvent = Union[TextDelta, ReasoningDelta, ToolCallEvent, UsageEvent, DoneEvent, ErrorEvent]


@dataclass(frozen=True)
class Capabilities:
    """
    What an adapter can do.
    """

    streaming:        bool = True
    function_calling: bool = True
    images:           bool = False
    json_mode:        bool = False

    def to_json(self) -> Dict[str, bool]:
        """
        Plain representation.
        """

        return {
            'streaming':        self.streaming,
            'function_calling': self.function_calling,
            'images':           self.images,
            'json_mode':        self.json_mode,
        }


@dataclass(frozen=True)
class ModelInfo:
    """
    One model a provider offers.

    Attributes:
        id: Model id.
        label: Display name.
        context_limit: Context window, when the provider says.
    """

    id:            str
    label:         str
    context_limit: Optional[int] = None


@dataclass
class Collected:
    """
    What one streamed answer produced, for callers that need the whole.
    """

    text:          str = ''
    reasoning:     str = ''
    calls:       List[ToolCall] = field(default_factory=list)
    input_tokens:  int = 0
    output_tokens: int = 0
    reason:        str = 'stop'
    error:         Optional[ErrorEvent] = None
