"""
Bridge messages: idempotent and gapless sends, delivery states, events
written with the change and forwarded to the interface.
"""

import asyncio

from fastapi.testclient import TestClient

from app.schemas.bridge import MessageCreate
from tests.bridge_support import BRIDGE, connect, conversation, poll, send, services, task


def test_idempotent_send_returns_the_original(client: TestClient) -> None:
    """
    The same key returns the first message (200) without a second row;
    keys are scoped per sender.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    first = send(client, chat['id'], 'once', key='k-1')
    again = send(client, chat['id'], 'twice?', key='k-1', expect=200)
    agent_same_key = send(client, chat['id'], 'agent', key='k-1', headers=agent.headers)

    assert again == first and agent_same_key['id'] != first['id']

    page = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()

    assert [item['seq'] for item in page['items']] == [1, 2] and page['next_after_seq'] == 2


def test_sequence_numbers_stay_gapless_under_concurrency(client: TestClient) -> None:
    """
    Concurrent senders get consecutive numbers with no gap or duplicate,
    and a concurrent duplicate key stores one message.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    async def burst():
        """
        Thirty sends at once, two of them with the same key.
        """

        async def one(index: int):
            """
            One send in its own unit of work.
            """

            key = 'dup' if index in (3, 4) else f'key-{index}'

            return await services_call(client, lambda bridge: bridge.messages.send(None, chat['id'], MessageCreate(content=f'm{index}'), key))

        return await asyncio.gather(*(one(index) for index in range(30)))

    results = client.portal.call(burst)
    seqs = sorted(message.seq for message, created in results if created)

    assert seqs == list(range(1, 30))
    assert len({message.id for message, _created in results}) == 29


async def services_call(client: TestClient, function):
    """
    Run a Bridge use case in its own unit of work (inside the app's loop).
    """

    container = client.app.state.container

    async with container.session_factory() as session:
        return await function(container.bridge.services(session))


def test_delivery_queued_until_the_agent_fetches_or_acks(client: TestClient) -> None:
    """
    A message to an offline agent stays queued; listing delivers it; ack
    delivers others; the agent can fail one and the user retry it.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    first = send(client, chat['id'], 'one')
    second = send(client, chat['id'], 'two')

    assert first['delivery'] == 'queued' and first['delivered_at'] is None

    page = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages', params={'after_seq': 1}, headers=agent.headers).json()

    assert [item['id'] for item in page['items']] == [second['id']]

    states = {item['id']: item['delivery'] for item in client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()['items']}

    assert states == {first['id']: 'queued', second['id']: 'delivered'}

    acked = client.post(f'{BRIDGE}/messages/ack', headers=agent.headers, json={'message_ids': [first['id'], second['id']]}).json()

    assert acked == {'delivered': [first['id']]}

    failed = client.post(f'{BRIDGE}/messages/{first["id"]}/fail', headers=agent.headers, json={'reason': 'too_long'}).json()
    agent_retry = client.post(f'{BRIDGE}/messages/{first["id"]}/retry', headers=agent.headers)
    retried = client.post(f'{BRIDGE}/messages/{first["id"]}/retry').json()

    assert failed['delivery'] == 'failed' and failed['failed_reason'] == 'too_long'
    assert agent_retry.status_code == 403
    assert retried['delivery'] == 'queued' and retried['attempts'] == 1 and retried['failed_reason'] is None

    types = [event['type'] for event in client.get(f'{BRIDGE}/events/poll').json()['events'] if event['conversation_id'] == chat['id']]

    assert types == [
        'conversation.created', 'message.created', 'message.created',
        'message.delivered', 'message.delivered', 'message.failed', 'message.retried',
    ]


def test_events_are_written_with_the_change_and_forwarded_to_the_interface(client: TestClient) -> None:
    """
    A send stores its event in the same transaction and the interface's
    WebSocket receives it as bridge.message with the full message.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        socket.send_json({'op': 'subscribe'})

        while socket.receive_json()['type'] != 'subscribed':
            pass

        sent = send(client, chat['id'], 'over the socket', headers=agent.headers)

        while (event := socket.receive_json())['type'] != 'bridge.message':
            pass

    assert event['data']['type'] == 'message.created'
    assert event['data']['message']['id'] == sent['id'] and event['data']['message']['content'] == 'over the socket'
    assert event['data']['event_id'] == client.get(f'{BRIDGE}/conversations/{chat["id"]}').json()['last_event_id']

    stored = services(client, lambda bridge: bridge.events.read(None, 0))

    assert [item.type for item in stored.events][-1] == 'message.created'


def test_editing_a_message_goes_back_to_it(client: TestClient) -> None:
    """
    Editing a message of the user changes its text, removes what came
    after it with the task of that work, continues the numbering from
    it and records `message.edited`; with an agent that connects on its
    own it is refused, as is an agent editing.
    """
    chat = conversation(client)
    first = send(client, chat['id'], 'scan the login form')
    work = task(client, conversation_id=chat['id'])
    send(client, chat['id'], 'and then the profile page', task_id=work['id'])
    client.post(f'{BRIDGE}/tasks/{work["id"]}/cancel')

    edited = client.put(f'{BRIDGE}/messages/{first["id"]}', json={'content': 'scan the signup form'})

    assert edited.status_code == 200, edited.text
    assert edited.json()['content'] == 'scan the signup form' and edited.json()['seq'] == 1

    page = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()

    assert [item['content'] for item in page['items']] == ['scan the signup form']
    assert client.get(f'{BRIDGE}/tasks/{work["id"]}').status_code == 404
    assert send(client, chat['id'], 'next')['seq'] == 2
    assert 'message.edited' in [event['type'] for event in poll(client)['events']]

    agent = connect(client)
    theirs = conversation(client, agent)
    read = send(client, theirs['id'], 'already read')

    assert client.put(f'{BRIDGE}/messages/{read["id"]}', json={'content': 'changed'}).status_code == 409
    assert client.put(f'{BRIDGE}/messages/{read["id"]}', json={'content': 'changed'}, headers=agent.headers).status_code == 403
