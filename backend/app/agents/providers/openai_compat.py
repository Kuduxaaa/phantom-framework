"""
OpenAI-compatible Chat Completions (OpenAI, DeepSeek, any compatible
endpoint, Ollama's and LM Studio's `/v1`).

Streaming: `POST {base}/chat/completions` with `stream: true` and
`stream_options.include_usage`; each `data:` chunk carries
`choices[0].delta` (text in `content`, reasoning in `reasoning_content`
or `reasoning` for DeepSeek, Ollama, LM Studio and relays, tool calls as
indexed fragments whose `arguments` are concatenated), `finish_reason`,
and finally `usage`; `[DONE]` ends the stream (a server that omits it
ends with the body). Models: `GET {base}/models`.
"""

import json

from typing import Any, AsyncIterator, Dict, List

from app.core.exceptions import ProviderFailedError
from app.agents.providers.base import Adapter, parsed_arguments
from app.agents.providers.failures import CONTEXT_WORDS
from app.agents.providers.types import (
    ChatMessage,
    ChatRequest,
    DoneEvent,
    ErrorEvent,
    ModelInfo,
    ReasoningDelta,
    StreamEvent,
    TextDelta,
    ToolCall,
    ToolCallEvent,
    UsageEvent,
)


def wire_message(message: ChatMessage) -> Dict[str, Any]:
    """
    One message in the Chat Completions format.
    """

    if message.role == 'tool':
        return {'role': 'tool', 'tool_call_id': message.tool_call_id, 'content': message.text}

    wired: Dict[str, Any] = {'role': message.role, 'content': message.text}

    if message.tool_calls:
        wired['tool_calls'] = [
            {'id': call.id, 'type': 'function', 'function': {'name': call.name, 'arguments': json.dumps(call.arguments)}}
            for call in message.tool_calls
        ]

    return wired


def request_body(request: ChatRequest) -> Dict[str, Any]:
    """
    The Chat Completions request body.
    """

    body: Dict[str, Any] = {
        'model':          request.model,
        'stream':         True,
        'stream_options': {'include_usage': True},
        'max_tokens':     request.max_tokens,
        'messages':       [{'role': 'system', 'content': request.system}, *(wire_message(item) for item in request.messages)],
    }

    if request.tools:
        body['tools'] = [
            {'type': 'function', 'function': {'name': tool.name, 'description': tool.description, 'parameters': tool.parameters}}
            for tool in request.tools
        ]

    return body


class ChunkReader:
    """
    Turns Chat Completions chunks into internal events.
    """

    def __init__(self) -> None:
        self.calls: Dict[int, Dict[str, str]] = {}
        self.reason = 'stop'

    def read(self, chunk: Dict[str, Any]) -> List[StreamEvent]:
        """
        Events of one chunk.
        """

        events: List[StreamEvent] = []

        if isinstance(chunk.get('error'), dict):
            message = str(chunk['error'].get('message') or 'The provider failed')

            if any(word in message.lower() for word in CONTEXT_WORDS):
                return [ErrorEvent('context_exceeded', message)]

            return [ErrorEvent('unavailable', message, transient=True)]

        for choice in chunk.get('choices') or []:
            delta = choice.get('delta') or {}
            thought = delta.get('reasoning_content') or delta.get('reasoning')

            if isinstance(thought, str) and thought:
                events.append(ReasoningDelta(thought))

            if delta.get('content'):
                events.append(TextDelta(str(delta['content'])))

            for fragment in delta.get('tool_calls') or []:
                slot = self.calls.setdefault(int(fragment.get('index', len(self.calls))), {'id': '', 'name': '', 'arguments': ''})
                function = fragment.get('function') or {}
                slot['id'] = fragment.get('id') or slot['id']
                slot['name'] = function.get('name') or slot['name']
                slot['arguments'] += function.get('arguments') or ''

            if choice.get('finish_reason'):
                self.reason = str(choice['finish_reason'])

        usage = chunk.get('usage')

        if isinstance(usage, dict):
            events.append(UsageEvent(int(usage.get('prompt_tokens') or 0), int(usage.get('completion_tokens') or 0)))

        return events

    def finish(self) -> List[StreamEvent]:
        """
        The assembled tool calls and the end.
        """

        events: List[StreamEvent] = [
            ToolCallEvent(ToolCall(slot['id'] or f'call_{index}', slot['name'], parsed_arguments(slot['arguments'])))
            for index, slot in sorted(self.calls.items())
            if slot['name']
        ]

        events.append(DoneEvent('tool_calls' if self.calls else self.reason))

        return events


class OpenAICompatAdapter(Adapter):
    """
    Chat Completions adapter.
    """

    def headers(self) -> Dict[str, str]:
        """
        Bearer credential when one is set (local servers need none).
        """

        headers = {'Accept': 'text/event-stream, application/json'}

        if self.config.api_key:
            headers['Authorization'] = f'Bearer {self.config.api_key}'

        return headers

    async def list_models(self) -> List[ModelInfo]:
        """
        `GET /models`.
        """

        data = await self.get_json('models')
        rows = data.get('data') if isinstance(data, dict) else data

        if not isinstance(rows, list):
            raise ProviderFailedError('This address answers, but not with a list of models. Check that it is the API address, which usually ends in /v1', 'unavailable')

        return sorted(
            (ModelInfo(id=str(row['id']), label=' '.join(str(row.get('name') or row['id']).split()), context_limit=row.get('context_length')) for row in rows or [] if isinstance(row, dict) and row.get('id')),
            key = lambda model: model.id,
        )

    async def events(self, request: ChatRequest) -> AsyncIterator[StreamEvent]:
        """
        Stream one answer.
        """

        reader = ChunkReader()

        async for name, data in self.post_events('chat/completions', request_body(request)):
            if name == 'phantom.error':
                yield self.phantom_error(data)

                return

            if data.strip() == '[DONE]':
                break

            try:
                chunk = json.loads(data)

            except ValueError:
                continue

            for event in reader.read(chunk):
                yield event

                if isinstance(event, ErrorEvent):
                    return

        for event in reader.finish():
            yield event
