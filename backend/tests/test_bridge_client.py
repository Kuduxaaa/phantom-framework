"""
The reference client (`docs/examples/bridge_client.py`) against a real
server: hello, listening with resume, answering a message, working a
task under its lease, and the polling fallback.
"""

import asyncio

from pathlib import Path

import httpx

from tests.bridge_live import Live, serve
from tests.test_bridge_events import reference_client


BRIDGE = '/api/v1/bridge'


def test_reference_client_answers_and_works_tasks(tmp_path: Path) -> None:
    """
    The client replies to the user's message, claims, reports on and
    completes its task over SSE, resumes from its saved cursor, and
    keeps working over long polling.
    """

    module = reference_client()
    state = tmp_path / 'cursor.json'

    async def scenario(live: Live):
        """
        Drive the client in a thread while the user acts over REST.
        """

        issued = await live.token('reference')
        client = module.BridgeClient(live.base, issued.plaintext, 'reference-client', state)
        hello = await asyncio.to_thread(client.hello)

        async with httpx.AsyncClient(base_url=live.base) as http:
            (await http.patch('/api/v1/workspace', json={'name': 'Ref', 'target_domain': 'ref.test'})).json()
            chat = (await http.post(f'{BRIDGE}/conversations', json={'agent_id': hello['agent_id']})).json()

            await http.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers={'Idempotency-Key': 'u1'}, json={'content': 'What changed?'})

            created = (await http.post(f'{BRIDGE}/tasks', json={'conversation_id': chat['id'], 'action': 'diff responses'})).json()

        done = []

        def listen() -> None:
            """
            Handle streamed events until both jobs are done.
            """

            for event in client.listen(stop=lambda: len(done) >= 2, read_timeout=10):
                result = module.handle(client, event)

                if result:
                    done.append(result)

        await asyncio.wait_for(asyncio.to_thread(listen), 20)

        async with httpx.AsyncClient(base_url=live.base) as http:
            messages = (await http.get(f'{BRIDGE}/conversations/{chat["id"]}/messages')).json()['items']
            finished = (await http.get(f'{BRIDGE}/tasks/{created["id"]}')).json()

            await http.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers={'Idempotency-Key': 'u2'}, json={'content': 'And now?'})

        resumed = module.BridgeClient(live.base, issued.plaintext, 'reference-client', state)
        resumed_cursor = resumed.cursor

        await asyncio.to_thread(resumed.hello)

        polled = await asyncio.to_thread(resumed.poll, 2)
        answers = [await asyncio.to_thread(module.handle, resumed, event) for event in polled]

        async with httpx.AsyncClient(base_url=live.base) as http:
            after = (await http.get(f'{BRIDGE}/conversations/{chat["id"]}/messages')).json()['items']

        return done, messages, finished, resumed_cursor, client.cursor, answers, after

    done, messages, finished, resumed_cursor, cursor, answers, after = asyncio.run(serve(tmp_path, scenario))

    assert sorted(item.split(' ')[0] for item in done) == ['completed', 'replied']
    assert [(item['sender']['kind'], item['content']) for item in messages] == [('user', 'What changed?'), ('agent', 'Received: What changed?')]
    assert messages[0]['delivery'] == 'delivered'
    assert finished['state'] == 'completed' and finished['result_text'] == 'Done: diff responses' and finished['progress']['percent'] == 50

    assert resumed_cursor == cursor > 0
    assert any(answer and answer.startswith('replied') for answer in answers)
    assert after[-1]['content'] == 'Received: And now?'
