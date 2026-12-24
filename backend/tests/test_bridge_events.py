"""
Bridge events: long-poll fallback, per-reader visibility, retention and
reset, and the SSE stream over a real server (resume ordering with
Last-Event-ID, heartbeat, streamed deltas, closing on revocation).
"""

import asyncio
import importlib.util
import json

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx

from fastapi.testclient import TestClient

from tests.agent_support import bearer
from tests.bridge_live import Live, serve
from tests.bridge_support import BRIDGE, connect, conversation, poll, send, services


CLIENT_PATH = Path(__file__).resolve().parents[2] / 'docs' / 'examples' / 'bridge_client.py'


def reference_client() -> Any:
    """
    The reference client module (`docs/examples/bridge_client.py`).
    """

    spec = importlib.util.spec_from_file_location('bridge_client', CLIENT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    return module


def test_poll_returns_ordered_events_and_waits(client: TestClient) -> None:
    """
    Poll answers the events after the cursor in id order; with wait and
    nothing new it holds, then returns an empty page with the same cursor.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    send(client, chat['id'], 'a')
    send(client, chat['id'], 'b')

    page = poll(client, 0, agent.headers)
    ids = [event['id'] for event in page['events']]

    assert ids == sorted(ids) and page['cursor'] == ids[-1] and page['reset'] is False
    assert [event['data']['message']['content'] for event in page['events'] if event['type'] == 'message.created'] == ['a', 'b']

    empty = client.get(f'{BRIDGE}/events/poll', params={'after': page['cursor'], 'wait': 0.3}, headers=agent.headers).json()

    assert empty == {'events': [], 'cursor': page['cursor'], 'reset': False}

    by_header = client.get(f'{BRIDGE}/events/poll', params={'after': 0}, headers={**agent.headers, 'Last-Event-ID': str(ids[0])}).json()

    assert by_header['events'][0]['id'] == ids[1]


def test_agents_only_read_their_events(client: TestClient) -> None:
    """
    The user reads every event; an agent only events of its own
    conversations and tasks.
    """

    alice = connect(client, 'alice')
    bob = connect(client, 'bob')
    mine = conversation(client, alice)
    other = conversation(client, bob)

    send(client, mine['id'], 'to alice')
    send(client, other['id'], 'to bob')

    alice_events = poll(client, 0, alice.headers)['events']
    user_events = poll(client, 0)['events']

    assert {event['conversation_id'] for event in alice_events if event['conversation_id']} == {mine['id']}
    assert {event['conversation_id'] for event in user_events if event['conversation_id']} == {mine['id'], other['id']}
    assert all(event['data'].get('agent_id') in (None, alice.agent_id) for event in alice_events if event['type'] == 'agent.status')


def test_retention_keeps_the_newest_and_signals_reset(client: TestClient) -> None:
    """
    Pruning keeps the newest events (never the head); a cursor older
    than the oldest kept event gets reset: true.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    for index in range(8):
        send(client, chat['id'], f'm{index}')

    before = poll(client, 0)['events']
    head = before[-1]['id']

    async def prune(bridge):
        """
        Keep the newest three.
        """

        deleted = await bridge.sweeps.events.prune(3, datetime(2000, 1, 1, tzinfo=timezone.utc))
        await bridge.sweeps.session.commit()

        return deleted

    assert services(client, prune) == len(before) - 3

    after = poll(client, 1)

    assert [event['id'] for event in after['events']] == [head - 2, head - 1, head] and after['reset'] is True
    assert poll(client, head - 3)['reset'] is False


async def read_events(live: Live, headers: Dict[str, str], count: int, stop_types=('message.created',), timeout: float = 10.0) -> List[Dict[str, Any]]:
    """
    Open the SSE stream and collect events until `count` of `stop_types`.
    """

    client = reference_client()
    found: List[Dict[str, Any]] = []
    comments = 0

    async with httpx.AsyncClient(base_url=live.base, timeout=httpx.Timeout(timeout)) as http:
        async with http.stream('GET', f'{BRIDGE}/events', headers=headers) as response:
            assert response.status_code == 200 and response.headers['content-type'].startswith('text/event-stream')

            lines: List[str] = []

            async for line in response.aiter_lines():
                if line.startswith(':'):
                    comments += 1

                lines.append(line)

                if line == '':
                    found = list(client.parse_sse(lines))

                    if sum(1 for event in found if event['event'] in stop_types) >= count:
                        break

    return [*found, {'event': '_comments', 'data': {'count': comments}, 'id': None}]


def test_sse_resumes_in_order_with_heartbeat_and_deltas(tmp_path: Path) -> None:
    """
    The stream replays stored events after Last-Event-ID in order, sends
    heartbeat comments, live events as they commit and ephemeral deltas
    (no id) of a streamed message.
    """

    async def scenario(live: Live):
        """
        Send, stream, resume.
        """

        issued = await live.token()

        async with httpx.AsyncClient(base_url=live.base) as http:
            hello = (await http.post(f'{BRIDGE}/hello', headers=bearer(issued.plaintext), json={'protocol': '1', 'client': {'name': 'sse'}})).json()
            headers = {**bearer(issued.plaintext), 'X-Phantom-Agent': hello['agent_id']}
            (await http.patch('/api/v1/workspace', json={'name': 'Live', 'target_domain': 'live.test'})).json()
            chat = (await http.post(f'{BRIDGE}/conversations', json={'agent_id': hello['agent_id']})).json()

            for index in range(3):
                await http.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers={'Idempotency-Key': f'k{index}'}, json={'content': f'm{index}'})

        first = await read_events(live, headers, 3)
        created = [event for event in first if event['event'] == 'message.created']
        resume_from = created[0]['id']
        resumed = await read_events(live, {**headers, 'Last-Event-ID': str(resume_from)}, 2)

        async def stream_later():
            """
            Stream a message once the listener is connected.
            """

            await asyncio.sleep(0.6)

            async with httpx.AsyncClient(base_url=live.base) as http:
                opened = (await http.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers={**headers, 'Idempotency-Key': 's'}, json={'streaming': True})).json()

                for piece in ('Hel', 'lo'):
                    await http.post(f'{BRIDGE}/messages/{opened["id"]}/deltas', headers=headers, json={'text': piece})

                await http.post(f'{BRIDGE}/messages/{opened["id"]}/finalize', headers=headers, json={})

        writer = asyncio.create_task(stream_later())
        live_events = await read_events(live, {**headers, 'Last-Event-ID': str(created[-1]['id'])}, 1, stop_types=('message.completed',))

        await writer

        return created, resumed, live_events

    created, resumed, live_events = asyncio.run(serve(tmp_path, scenario, {'BRIDGE_HEARTBEAT_SECONDS': 0.2}))

    assert [event['data']['data']['message']['content'] for event in created] == ['m0', 'm1', 'm2']
    assert [event['id'] for event in created] == sorted(event['id'] for event in created)

    resumed_created = [event for event in resumed if event['event'] == 'message.created']

    assert [event['data']['data']['message']['content'] for event in resumed_created] == ['m1', 'm2']
    assert all(event['id'] is None or event['id'] > created[0]['id'] for event in resumed)

    deltas = [event for event in live_events if event['event'] == 'message.delta']
    completed = next(event for event in live_events if event['event'] == 'message.completed')

    assert [(event['data']['offset'], event['data']['text']) for event in deltas] == [(0, 'Hel'), (3, 'lo')]
    assert all(event['id'] is None for event in deltas)
    assert completed['data']['data']['message']['content'] == 'Hello' and completed['data']['data']['message']['streaming'] is False
    assert live_events[-1]['data']['count'] >= 1


def test_sse_closes_when_the_token_is_revoked(tmp_path: Path) -> None:
    """
    Revoking the token ends the open stream with stream.closed and the
    next request is refused.
    """

    async def scenario(live: Live):
        """
        Listen, revoke, try again.
        """

        issued = await live.token()
        headers = bearer(issued.plaintext)

        async with httpx.AsyncClient(base_url=live.base) as http:
            hello = (await http.post(f'{BRIDGE}/hello', headers=headers, json={'protocol': '1', 'client': {'name': 'closing'}})).json()

        headers['X-Phantom-Agent'] = hello['agent_id']

        async def revoke_later():
            """
            Revoke once the stream is open.
            """

            while live.container.agents.streams.count() == 0:
                await asyncio.sleep(0.05)

            await live.agents(lambda services: services.tokens.revoke(issued.token.id))

        revoker = asyncio.create_task(revoke_later())
        events = await read_events(live, headers, 1, stop_types=('stream.closed',))

        await revoker

        async with httpx.AsyncClient(base_url=live.base) as http:
            refused = await http.get(f'{BRIDGE}/events/poll', headers=headers)

        return events, refused.status_code, json.loads(refused.text)['error']['code'], live.container.agents.streams.count()

    events, status, code, open_streams = asyncio.run(serve(tmp_path, scenario))
    closed = next(event for event in events if event['event'] == 'stream.closed')

    assert closed['data'] == {'reason': 'token_revoked'} and closed['id'] is None
    assert status == 401 and code == 'token_revoked' and open_streams == 0
