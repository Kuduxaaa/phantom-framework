"""
Streaming from a real, slow provider on a loopback port, per wire
format (OpenAI Chat Completions, Anthropic Messages, Gemini SSE): pieces
must reach each layer as the server writes them, not at the end.

- Adapter: the guarded client yields each delta while the server is
  still writing the rest.
- Bridge and WebSocket: `bridge.delta` events reach the interface in
  order and before `message.completed`.
- Reasoning: a model that reasons first (or a relay that buffers the
  answer while emulating tools, the case the owner hit) streams its
  reasoning live into a `reasoning` message, closed before the answer.
"""

import asyncio
import time

from typing import List, Tuple

import pytest

from app.agents.providers import ProviderConfig, adapter_for
from app.agents.providers.types import ChatMessage, ChatRequest, DoneEvent, ReasoningDelta, TextDelta
from app.core.agents.egress import EgressRule
from tests.provider_support import conversation, create_provider, messages, send
from tests.slow_provider import MODEL, SlowProvider, slow_provider


KINDS = ('openai_compatible', 'anthropic', 'gemini')

CHUNKS = 8

DELAY = 0.08


def adapter_events(fake: SlowProvider, kind: str) -> List[Tuple[float, object]]:
    """
    Each event the adapter yields with the moment it arrived.
    """

    built = adapter_for(kind, ProviderConfig(fake.base(kind), 'test-key', EgressRule('local', '127.0.0.1', fake.port)))
    request = ChatRequest(MODEL, 'system', (ChatMessage('user', 'hi'),), (), 64)

    async def run() -> List[Tuple[float, object]]:
        return [(time.monotonic(), event) async for event in built.stream(request)]

    return asyncio.run(run())


def assert_incremental(arrivals: List[float], fake: SlowProvider) -> None:
    """
    Pieces arrived in order, spread over the stream, the first while the
    server was still writing.
    """

    assert len(arrivals) >= CHUNKS - 1
    assert arrivals == sorted(arrivals)
    assert arrivals[0] < fake.sent[-1]
    assert arrivals[-1] - arrivals[0] >= (CHUNKS - 2) * DELAY * 0.5


@pytest.mark.parametrize('kind', KINDS)
def test_adapter_yields_each_delta_as_the_server_writes_it(kind):
    with slow_provider(chunks=CHUNKS, delay=DELAY) as fake:
        events = adapter_events(fake, kind)

    texts = [(at, event) for at, event in events if isinstance(event, TextDelta)]

    assert ''.join(event.text for _, event in texts) == fake.text
    assert_incremental([at for at, _ in texts], fake)
    assert isinstance(events[-1][1], DoneEvent)


@pytest.mark.parametrize('kind', KINDS)
def test_adapter_streams_reasoning_apart_from_the_answer(kind):
    with slow_provider(chunks=CHUNKS, delay=DELAY, reasoning=True) as fake:
        events = adapter_events(fake, kind)

    thoughts = [(at, event) for at, event in events if isinstance(event, ReasoningDelta)]
    answer = ''.join(event.text for _, event in events if isinstance(event, TextDelta))

    assert answer == fake.text and 'thought' not in answer
    assert ''.join(event.text for _, event in thoughts).startswith('thought0 thought1 ')
    assert_incremental([at for at, _ in thoughts], fake)


def test_openai_stream_without_done_sentinel_ends_with_the_body():
    with slow_provider(chunks=CHUNKS, delay=0.01, done=False) as fake:
        events = adapter_events(fake, 'openai_compatible')

    assert ''.join(event.text for _, event in events if isinstance(event, TextDelta)) == fake.text
    assert isinstance(events[-1][1], DoneEvent)


def watch_turn(client, kind: str, fake: SlowProvider) -> Tuple[dict, List[Tuple[float, dict]]]:
    """
    Run one turn against the slow provider and record every Bridge event
    the interface's WebSocket received, with its arrival time, until the
    answer completed.
    """
    provider = create_provider(client, kind=kind, base_url=fake.base(kind), model=MODEL, secret='test-key', display_name=f'Slow {kind}')
    chat = conversation(client, provider)
    seen: List[Tuple[float, dict]] = []

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        socket.send_json({'op': 'subscribe'})

        while socket.receive_json()['type'] != 'subscribed':
            pass

        send(client, chat['id'], 'hi')

        while True:
            event = socket.receive_json()
            data = event.get('data') or {}
            message = data.get('message') or {}

            if event['type'] in ('bridge.delta', 'bridge.message'):
                seen.append((time.monotonic(), event))

            if data.get('type') == 'message.completed' and message.get('type') == 'text' and message['sender']['kind'] == 'provider':
                return chat, seen


def deltas_of(seen: List[Tuple[float, dict]], message_type: str) -> Tuple[int, List[float], List[str]]:
    """
    The id of the provider message of a type and the arrival times and
    texts of its deltas.
    """

    created = next(event['data']['message']['id'] for _, event in seen if event['data'].get('type') == 'message.created' and event['data']['message']['type'] == message_type and event['data']['message']['sender']['kind'] == 'provider')
    pieces = [(at, event['data']['text']) for at, event in seen if event['type'] == 'bridge.delta' and event['data']['message_id'] == created]

    return created, [at for at, _ in pieces], [text for _, text in pieces]


def completed_at(seen: List[Tuple[float, dict]], message_id: int) -> float:
    """
    When the interface heard a message completed.
    """

    return next(at for at, event in seen if event['data'].get('type') == 'message.completed' and event['data']['message']['id'] == message_id)


@pytest.mark.parametrize('kind', KINDS)
def test_bridge_deltas_reach_the_websocket_before_completion(client, kind):
    with slow_provider(chunks=CHUNKS, delay=DELAY) as fake:
        chat, seen = watch_turn(client, kind, fake)

    message_id, arrivals, texts = deltas_of(seen, 'text')

    assert ''.join(texts) == fake.text
    assert len(arrivals) >= CHUNKS // 2
    assert arrivals == sorted(arrivals) and arrivals[0] < fake.sent[-1]
    assert arrivals[-1] - arrivals[0] >= (CHUNKS - 2) * DELAY * 0.5
    assert arrivals[-1] <= completed_at(seen, message_id)

    stored = [row for row in messages(client, chat['id']) if row['sender']['kind'] == 'provider']

    assert [(row['type'], row['content']) for row in stored] == [('text', fake.text)]


@pytest.mark.parametrize('kind', KINDS)
def test_reasoning_streams_live_before_a_buffered_answer(client, kind):
    with slow_provider(chunks=CHUNKS, delay=DELAY, reasoning=True) as fake:
        chat, seen = watch_turn(client, kind, fake)

    thought_id, arrivals, texts = deltas_of(seen, 'reasoning')
    answer_id, _, answer = deltas_of(seen, 'text')
    answer_created = next(at for at, event in seen if event['data'].get('type') == 'message.created' and event['data']['message']['id'] == answer_id)

    assert ''.join(answer) == fake.text
    assert len(arrivals) >= CHUNKS // 2 and arrivals[0] < fake.sent[-1]
    assert arrivals[-1] - arrivals[0] >= (CHUNKS - 2) * DELAY * 0.5
    assert completed_at(seen, thought_id) <= answer_created

    stored = {row['type']: row['content'] for row in messages(client, chat['id']) if row['sender']['kind'] == 'provider'}

    assert stored['text'] == fake.text and stored['reasoning'] == ''.join(texts) and 'word' not in stored['reasoning']
