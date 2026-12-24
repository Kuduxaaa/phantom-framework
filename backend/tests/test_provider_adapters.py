"""
Provider adapters against recorded-format SSE bodies: text, tool calls
(fragmented and complete), usage, error mapping, model discovery and the
wire format of requests. Every response comes from an in-memory httpx
transport; nothing reaches a network.
"""

import asyncio
import json

from typing import Callable, List

import httpx
import pytest

from app.agents.providers import ProviderConfig, adapter_for
from app.agents.providers.sse import parse_text
from app.agents.providers.types import (
    ChatMessage,
    ChatRequest,
    DoneEvent,
    ErrorEvent,
    TextDelta,
    ToolCall,
    ToolCallEvent,
    ToolSpec,
    UsageEvent,
)
from app.core.agents.egress import EgressRule
from app.core.exceptions import ProviderFailedError


KEY = 'sk-test-0123456789abcdef'


def sse(*events) -> str:
    """
    An SSE body from (event, data) pairs or data objects.
    """

    lines = []

    for item in events:
        name, data = item if isinstance(item, tuple) else (None, item)

        if name:
            lines.append(f'event: {name}')

        lines.append(f'data: {data if isinstance(data, str) else json.dumps(data)}')
        lines.append('')

    return '\n'.join(lines) + '\n'


def adapter(kind: str, handler: Callable[[httpx.Request], httpx.Response], base: str = 'https://api.example.com/v1'):
    """
    An adapter whose client answers from a handler.
    """

    built = adapter_for(kind, ProviderConfig(base, KEY, EgressRule('remote')))
    seen: List[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)

        return handler(request)

    built.client = lambda: httpx.AsyncClient(transport=httpx.MockTransport(record), follow_redirects=False)

    return built, seen


def collect(built, request: ChatRequest) -> list:
    """
    Every event of one streamed answer.
    """

    async def run():
        return [event async for event in built.stream(request)]

    return asyncio.run(run())


REQUEST = ChatRequest(
    model      = 'm-1',
    system     = 'framing',
    messages   = (
        ChatMessage('user', 'hi'),
        ChatMessage('assistant', '', (ToolCall('c1', 'workspace_get', {}),)),
        ChatMessage('tool', '{"name":"Lab"}', tool_call_id='c1', name='workspace_get'),
    ),
    tools      = (ToolSpec('workspace_get', 'Read a workspace', {'type': 'object', 'properties': {'q': {'anyOf': [{'type': 'string'}, {'type': 'null'}]}}}),),
    max_tokens = 256,
)


def test_sse_parser_joins_data_and_skips_comments():
    events = parse_text(': keep-alive\nevent: a\ndata: one\ndata: two\n\ndata: [DONE]\n')

    assert list(events) == [('a', 'one\ntwo'), (None, '[DONE]')]


def test_openai_stream_with_text_fragmented_tool_calls_and_usage():
    body = sse(
        {'choices': [{'delta': {'content': 'Hel'}}]},
        {'choices': [{'delta': {'content': 'lo'}}]},
        {'choices': [{'delta': {'tool_calls': [{'index': 0, 'id': 'call_1', 'function': {'name': 'note_list', 'arguments': '{"lim'}}]}}]},
        {'choices': [{'delta': {'tool_calls': [{'index': 0, 'function': {'arguments': 'it": 5}'}}]}, 'finish_reason': 'tool_calls'}]},
        {'choices': [], 'usage': {'prompt_tokens': 11, 'completion_tokens': 7}},
        '[DONE]',
    )

    built, seen = adapter('openai', lambda request: httpx.Response(200, text=body, headers={'content-type': 'text/event-stream'}))
    events = collect(built, REQUEST)

    assert events == [
        TextDelta('Hel'),
        TextDelta('lo'),
        UsageEvent(11, 7),
        ToolCallEvent(ToolCall('call_1', 'note_list', {'limit': 5})),
        DoneEvent('tool_calls'),
    ]

    sent = json.loads(seen[0].content)

    assert seen[0].url.path == '/v1/chat/completions'
    assert seen[0].headers['authorization'] == f'Bearer {KEY}'
    assert sent['stream'] is True and sent['stream_options'] == {'include_usage': True}
    assert sent['messages'][0] == {'role': 'system', 'content': 'framing'}
    assert sent['messages'][2]['tool_calls'][0]['function']['name'] == 'workspace_get'
    assert sent['messages'][3] == {'role': 'tool', 'tool_call_id': 'c1', 'content': '{"name":"Lab"}'}
    assert sent['tools'][0]['function']['name'] == 'workspace_get'


def test_anthropic_stream_with_tool_use_and_usage():
    body = sse(
        ('message_start', {'type': 'message_start', 'message': {'usage': {'input_tokens': 25}}}),
        ('content_block_start', {'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': ''}}),
        ('content_block_delta', {'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': 'Reading'}}),
        ('content_block_stop', {'type': 'content_block_stop', 'index': 0}),
        ('content_block_start', {'type': 'content_block_start', 'index': 1, 'content_block': {'type': 'tool_use', 'id': 'toolu_1', 'name': 'workspace_get', 'input': {}}}),
        ('content_block_delta', {'type': 'content_block_delta', 'index': 1, 'delta': {'type': 'input_json_delta', 'partial_json': '{"x":'}}),
        ('content_block_delta', {'type': 'content_block_delta', 'index': 1, 'delta': {'type': 'input_json_delta', 'partial_json': ' 1}'}}),
        ('content_block_stop', {'type': 'content_block_stop', 'index': 1}),
        ('message_delta', {'type': 'message_delta', 'delta': {'stop_reason': 'tool_use'}, 'usage': {'output_tokens': 9}}),
        ('message_stop', {'type': 'message_stop'}),
    )

    built, seen = adapter('anthropic', lambda request: httpx.Response(200, text=body), base='https://api.anthropic.com')
    events = collect(built, REQUEST)

    assert events == [TextDelta('Reading'), ToolCallEvent(ToolCall('toolu_1', 'workspace_get', {'x': 1})), UsageEvent(25, 9), DoneEvent('tool_calls')]

    sent = json.loads(seen[0].content)

    assert seen[0].url.path == '/v1/messages' and seen[0].headers['x-api-key'] == KEY and seen[0].headers['anthropic-version']
    assert sent['system'] == 'framing' and sent['tools'][0]['input_schema']['type'] == 'object'
    assert sent['messages'][1]['content'][0] == {'type': 'tool_use', 'id': 'c1', 'name': 'workspace_get', 'input': {}}
    assert sent['messages'][2] == {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': 'c1', 'content': '{"name":"Lab"}'}]}


def test_anthropic_error_event_maps_to_a_code():
    body = sse(('error', {'type': 'error', 'error': {'type': 'overloaded_error', 'message': 'Overloaded'}}))
    built, _ = adapter('anthropic', lambda request: httpx.Response(200, text=body))

    assert collect(built, REQUEST) == [ErrorEvent('unavailable', 'Overloaded')]


def test_gemini_stream_with_function_call_and_usage():
    body = sse(
        {'candidates': [{'content': {'parts': [{'text': 'Let me check'}]}}]},
        {'candidates': [{'content': {'parts': [{'functionCall': {'name': 'workspace_get', 'args': {'q': 'a'}}}]}, 'finishReason': 'STOP'}], 'usageMetadata': {'promptTokenCount': 40, 'candidatesTokenCount': 6}},
    )

    built, seen = adapter('gemini', lambda request: httpx.Response(200, text=body), base='https://generativelanguage.googleapis.com/v1beta')
    events = collect(built, REQUEST)

    assert events == [TextDelta('Let me check'), ToolCallEvent(ToolCall('gemini_1', 'workspace_get', {'q': 'a'})), UsageEvent(40, 6), DoneEvent('tool_calls')]

    sent = json.loads(seen[0].content)

    assert seen[0].url.path == '/v1beta/models/m-1:streamGenerateContent' and seen[0].url.params['alt'] == 'sse'
    assert seen[0].headers['x-goog-api-key'] == KEY and 'key' not in seen[0].url.params
    assert sent['tools'][0]['functionDeclarations'][0]['parameters']['properties']['q'] == {'type': 'string'}
    assert sent['contents'][2]['parts'][0]['functionResponse']['name'] == 'workspace_get'


def test_http_failures_map_to_stable_codes_and_never_echo_the_key():
    cases = [
        (401, {'error': {'message': f'Incorrect API key provided: {KEY}'}}, {}, 'auth'),
        (429, {'error': {'message': 'Slow down'}}, {'retry-after': '12'}, 'rate_limit'),
        (404, {'error': {'message': 'The model m-1 does not exist'}}, {}, 'invalid_model'),
        (400, {'error': {'message': "This model's maximum context length is 8192 tokens"}}, {}, 'context_exceeded'),
        (503, {'error': {'message': 'Down for maintenance'}}, {}, 'unavailable'),
        (302, {}, {'location': 'http://169.254.169.254/'}, 'unavailable'),
    ]

    for status, body, headers, code in cases:
        built, _ = adapter('openai', lambda request, status=status, body=body, headers=headers: httpx.Response(status, json=body, headers=headers))
        events = collect(built, REQUEST)

        assert len(events) == 1 and events[0].code == code, (status, events)
        assert KEY not in events[0].message

    built, _ = adapter('openai', lambda request: httpx.Response(429, json={}, headers={'retry-after': '12'}))

    assert collect(built, REQUEST)[0].retry_after == 12.0


def test_network_failures_are_transient():
    def refuse(request):
        raise httpx.ConnectError('refused', request=request)

    built, _ = adapter('openai', refuse)
    events = collect(built, REQUEST)

    assert events[0].code == 'unavailable' and events[0].transient is True


def test_model_discovery_per_family():
    openai, _ = adapter('openai', lambda request: httpx.Response(200, json={'data': [{'id': 'b'}, {'id': 'a'}]}))
    anthropic, _ = adapter('anthropic', lambda request: httpx.Response(200, json={'data': [{'id': 'claude-x', 'display_name': 'Claude X'}]}))
    gemini, _ = adapter('gemini', lambda request: httpx.Response(200, json={'models': [
        {'name': 'models/gemini-pro', 'displayName': 'Gemini Pro', 'inputTokenLimit': 32000, 'supportedGenerationMethods': ['generateContent']},
        {'name': 'models/embed', 'supportedGenerationMethods': ['embedContent']},
    ]}))

    assert [model.id for model in asyncio.run(openai.list_models())] == ['a', 'b']
    assert asyncio.run(anthropic.list_models())[0].label == 'Claude X'
    assert [(model.id, model.context_limit) for model in asyncio.run(gemini.list_models())] == [('gemini-pro', 32000)]


def test_cancel_stops_the_stream():
    body = sse({'choices': [{'delta': {'content': 'a'}}]}, {'choices': [{'delta': {'content': 'b'}}]}, '[DONE]')
    built, _ = adapter('openai', lambda request: httpx.Response(200, text=body))
    cancel = asyncio.Event()

    async def run():
        found = []

        async for event in built.stream(REQUEST, cancel):
            found.append(event)
            cancel.set()

        return found

    assert asyncio.run(run()) == [TextDelta('a'), ErrorEvent('interrupted', 'Stopped')]


def test_an_address_that_is_not_a_model_api_fails_the_test():
    """
    A server that answers JSON without a model list is not a working
    provider with zero models.
    """

    with pytest.raises(ProviderFailedError, match='list of models'):
        asyncio.run(adapter('openai', lambda _request: httpx.Response(200, json={'status': 'ok'}))[0].list_models())
