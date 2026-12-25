"""
One model round of a turn: stream the answer into the conversation as
it arrives (deltas coalesced into small pieces), collect the tool calls
and the usage, and retry a few times when a transient error happened
before anything was produced.

A model that reasons visibly (DeepSeek's `reasoning_content`, Anthropic
thinking, Gemini thoughts) streams that reasoning into its own
`reasoning` message, closed as soon as the answer or a tool call starts,
so the interface shows progress even when a server (a relay emulating
tools, a reasoning model) sends the answer only at the end.
"""

import asyncio
import time

from typing import Optional

from app.agents.providers import Adapter
from app.agents.providers.types import (
    ChatRequest,
    Collected,
    DoneEvent,
    ErrorEvent,
    ReasoningDelta,
    TextDelta,
    ToolCallEvent,
    UsageEvent,
)
from app.core.bridge.protocol import MessageType
from app.services.providers.turns.bridge_ops import TurnBridge


FLUSH_CHARS = 64

FLUSH_SECONDS = 0.08

RETRY_DELAYS = (1.0, 4.0, 10.0)

RETRY_WITHIN = 60.0

PLACEHOLDERS = frozenset({'(empty reply)', '(empty response)', '(empty message)', '(no content)', '(no response)'})


LEFTOVERS = frozenset('{}[]()<>`\'",;:|/\\')


def is_leftover(text: str) -> bool:
    """
    Whether a text is blank or only brackets, quotes and separators:
    what is left when a server cuts a tool call out of the answer.
    """

    return all(character.isspace() or character in LEFTOVERS for character in text)


def may_be_placeholder(text: str) -> bool:
    """
    Whether an answer so far is blank, is the leftover of a tool call, or
    could still turn out to be only what some servers send in place of an
    answer that has no text.
    """

    if is_leftover(text):
        return True

    said = text.strip().lower()

    return any(item.startswith(said) for item in PLACEHOLDERS)


class Channel:
    """
    One streamed message of a round (the answer, or the reasoning).

    Attributes:
        bridge: Bridge operations.
        conversation_id: Conversation.
        task_id: The turn's task.
        type: Message type it opens.
        message_id: The streamed message, once opened.
    """

    def __init__(self, bridge: TurnBridge, conversation_id: int, task_id: Optional[int], type: MessageType):
        self.bridge = bridge
        self.conversation_id = conversation_id
        self.task_id = task_id
        self.type = type
        self.message_id: Optional[int] = None
        self.buffer = ''
        self.lock = asyncio.Lock()
        self.timer: Optional[asyncio.Task] = None

    async def write(self, text: str) -> None:
        """
        Add text: the first piece opens the message at once, later
        pieces are sent in small batches (by size, or after a short pause).
        """

        self.buffer += text

        if self.message_id is None or len(self.buffer) >= FLUSH_CHARS:
            await self.flush()

        elif self.timer is None or self.timer.done():
            self.timer = asyncio.get_running_loop().create_task(self.later())

    async def later(self) -> None:
        """
        Flush what is still buffered after a short pause. Once the pause
        is over the flush is shielded: `close` cancels the timer, and a
        flush cancelled after taking the buffer would lose that piece.
        """

        await asyncio.sleep(FLUSH_SECONDS)
        await asyncio.shield(self.flush())

    async def flush(self) -> None:
        """
        Send what is buffered.
        """

        async with self.lock:
            if not self.buffer:
                return

            if self.message_id is None:
                self.message_id = await self.bridge.open_stream(self.conversation_id, self.task_id, self.type)

            text, self.buffer = self.buffer, ''

            await self.bridge.append(self.message_id, text)

    async def close(self) -> None:
        """
        Flush and store the message, if any was streamed.
        """

        if self.timer is not None and not self.timer.done():
            self.timer.cancel()

        await self.flush()

        if self.message_id is not None:
            await self.bridge.finalize(self.message_id)
            self.message_id = None


class RoundStream:
    """
    Streams one round into the conversation: reasoning first, then the
    answer.

    Attributes:
        answer: The answer's channel.
        thought: The reasoning's channel.
    """

    def __init__(self, bridge: TurnBridge, conversation_id: int, task_id: Optional[int]):
        self.answer = Channel(bridge, conversation_id, task_id, MessageType.TEXT)
        self.thought = Channel(bridge, conversation_id, task_id, MessageType.REASONING)

    async def write(self, text: str) -> None:
        """
        Stream answer text; the reasoning, if any, is closed first.
        """

        await self.thought.close()
        await self.answer.write(text)

    async def think(self, text: str) -> None:
        """
        Stream reasoning text.
        """

        await self.thought.write(text)

    async def close(self) -> None:
        """
        Store whatever was streamed.
        """

        await self.thought.close()
        await self.answer.close()


async def once(adapter: Adapter, request: ChatRequest, stream: RoundStream) -> Collected:
    """
    Stream one answer. A placeholder a server sent instead of an empty
    answer is not text of the model: it is neither shown nor kept.
    """

    got = Collected()
    held = ''

    async for event in adapter.stream(request):
        if isinstance(event, TextDelta):
            got.text += event.text
            held += event.text

            if not may_be_placeholder(got.text):
                await stream.write(held)
                held = ''

        elif isinstance(event, ReasoningDelta):
            got.reasoning += event.text
            await stream.think(event.text)

        elif isinstance(event, ToolCallEvent):
            got.calls.append(event.call)
            await stream.thought.close()

        elif isinstance(event, UsageEvent):
            got.input_tokens = max(got.input_tokens, event.input_tokens)
            got.output_tokens = max(got.output_tokens, event.output_tokens)

        elif isinstance(event, DoneEvent):
            got.reason = event.reason

        elif isinstance(event, ErrorEvent):
            got.error = event

            break

    if is_leftover(got.text) or got.text.strip().lower() in PLACEHOLDERS:
        got.text = ''

    elif held:
        await stream.write(held)

    return got


async def run_round(adapter: Adapter, request: ChatRequest, stream: RoundStream) -> Collected:
    """
    Stream one answer, retrying after growing pauses on a transient error
    that happened before any text, reasoning or call was produced. A
    provider that already took a minute to fail is not asked again.
    """

    started = time.monotonic()
    got = await once(adapter, request, stream)

    for delay in RETRY_DELAYS:
        if got.error is None or not got.error.transient or got.text or got.reasoning or got.calls or time.monotonic() - started > RETRY_WITHIN:
            break

        await asyncio.sleep(max(delay, got.error.retry_after or 0))

        got = await once(adapter, request, stream)

    await stream.close()

    return got
