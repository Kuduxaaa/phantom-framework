"""
Streamed messages: deltas are ephemeral, offsets are checked, only the
sender streams, the final text is stored; the provider runtime API
(Phase D) streams into a provider conversation; ephemeral events reach
only the readers they concern.
"""

from fastapi.testclient import TestClient

from app.core.agents.permissions import GrantSet
from app.core.agents.principal import Principal, PrincipalKind
from app.runtime.bridge_hub import Ephemeral
from app.services.bridge import sees
from tests.bridge_support import BRIDGE, connect, conversation, error, poll, services


def open_stream(client: TestClient, conversation_id: int, headers: dict) -> dict:
    """
    An empty streamed message of the agent.
    """

    response = client.post(f'{BRIDGE}/conversations/{conversation_id}/messages', headers={**headers, 'Idempotency-Key': 'stream'}, json={'streaming': True})

    assert response.status_code == 201, response.text

    return response.json()


def test_agent_streams_and_finalizes(client: TestClient) -> None:
    """
    Deltas land at increasing offsets, a wrong offset is 409, another
    sender is refused, deltas are not stored, finalize stores the text.
    """
    agent = connect(client)
    other = connect(client, 'other')
    chat = conversation(client, agent)
    message = open_stream(client, chat['id'], agent.headers)

    assert message['streaming'] is True and message['content'] == '' and message['delivery'] == 'queued'

    first = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', headers=agent.headers, json={'text': 'The response '}).json()
    second = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', headers=agent.headers, json={'text': 'leaks a key.', 'offset': 13}).json()
    wrong = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', headers=agent.headers, json={'text': 'x', 'offset': 3})
    user = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', json={'text': 'x'})
    stranger = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', headers=other.headers, json={'text': 'x'})

    assert first == {'message_id': message['id'], 'offset': 0, 'length': 13} and second['offset'] == 13 and second['length'] == 25
    assert wrong.status_code == 409 and error(wrong)['details'] == {'expected': 25, 'offset': 3}
    assert user.status_code == 409 and stranger.status_code == 404

    stored = [event['type'] for event in poll(client)['events'] if event['conversation_id'] == chat['id']]

    assert 'message.delta' not in stored

    final = client.post(f'{BRIDGE}/messages/{message["id"]}/finalize', headers=agent.headers, json={}).json()
    closed = client.post(f'{BRIDGE}/messages/{message["id"]}/deltas', headers=agent.headers, json={'text': 'late'})

    assert final['content'] == 'The response leaks a key.' and final['streaming'] is False and final['delivery'] == 'delivered'
    assert closed.status_code == 409 and error(closed)['code'] == 'invalid_state'
    assert [event['type'] for event in poll(client)['events'] if event['conversation_id'] == chat['id']][-1] == 'message.completed'


def test_provider_runtime_streams_into_a_provider_conversation(client: TestClient) -> None:
    """
    The service API a provider runtime calls: begin, append, finalize;
    the message is the provider's and reaches the interface as deltas.
    """
    chat = conversation(client, None, provider_id='anthropic')

    async def run(bridge):
        """
        Stream one answer.
        """

        streams = bridge.streams
        message = await streams.begin_provider(chat['id'])
        conversation_row = await streams.conversations.get(chat['id'])

        await streams.append_to(message, conversation_row, 'Hi ')
        await streams.append_to(message, conversation_row, 'there')

        return await streams.finalize_message(message, conversation_row)

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        socket.send_json({'op': 'subscribe'})

        while socket.receive_json()['type'] != 'subscribed':
            pass

        final = services(client, run)
        deltas = []

        while (event := socket.receive_json())['type'] != 'bridge.message' or event['data']['type'] != 'message.completed':
            if event['type'] == 'bridge.delta':
                deltas.append(event['data']['text'])

    assert final.sender.kind == 'provider' and final.content == 'Hi there' and final.delivery == 'delivered'
    assert deltas == ['Hi ', 'there']


def test_ephemeral_events_reach_only_their_readers() -> None:
    """
    The user sees every ephemeral event; an agent only those naming it.
    """

    agent = Principal(PrincipalKind.AGENT, grants=GrantSet.parse({'bridge': ['read']}), agent_id=5)
    event = Ephemeral('message.delta', {'text': 'x'}, frozenset({5}))

    assert sees(None, event) and sees(agent, event)
    assert not sees(agent, Ephemeral('message.delta', {}, frozenset({6})))
