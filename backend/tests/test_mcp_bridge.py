"""
The Bridge for agents that speak only MCP: inbox, reply, task claim and
update, workspace context, the inbox resource and its update mapping.
"""

import json

from fastapi.testclient import TestClient

from app.core.events import Event
from app.mcp.realtime import resource_uris
from app.mcp.resources.bridge import BRIDGE_INBOX
from tests.agent_support import issue_token
from tests.bridge_support import BRIDGE, conversation, send, task
from tests.test_mcp import rpc


def call(client: TestClient, token: str, name: str, /, **arguments) -> dict:
    """
    Call a tool with a token; the decoded result or error.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']

    return json.loads(result['content'][0]['text'])


def mcp_agent(client: TestClient, preset: str = 'research_assistant') -> tuple:
    """
    A token used over MCP and the public id of its agent.
    """

    plaintext, _token = issue_token(client, f'mcp-{preset}', preset=preset)
    inbox = call(client, plaintext, 'bridge_inbox')

    return plaintext, inbox['agent_id']


def test_inbox_reply_and_tasks_over_mcp(client: TestClient) -> None:
    """
    The inbox delivers waiting messages and lists open tasks; replies are
    the agent's own; claims and updates follow the lease rules.
    """
    token, agent_id = mcp_agent(client)

    assert agent_id.startswith('agt_')

    chat = client.post(f'{BRIDGE}/conversations', json={'agent_id': agent_id}).json()
    waiting = send(client, chat['id'], 'please summarise')
    queued = task(client, conversation_id=chat['id'])

    inbox = call(client, token, 'bridge_inbox')

    assert [item['id'] for item in inbox['messages']] == [waiting['id']] and inbox['messages'][0]['delivery'] == 'delivered'
    assert [item['id'] for item in inbox['tasks']] == [queued['id']] and inbox['more_messages'] is False
    assert call(client, token, 'bridge_inbox')['messages'] == []

    reply = call(client, token, 'bridge_reply', conversation_id=chat['id'], content='On it', idempotency_key='r1')
    again = call(client, token, 'bridge_reply', conversation_id=chat['id'], content='On it', idempotency_key='r1')

    assert reply['created'] is True and again['created'] is False and again['message']['id'] == reply['message']['id']
    assert reply['message']['sender'] == {'kind': 'agent', 'agent_id': agent_id}

    claimed = call(client, token, 'task_claim', task_id=queued['id'])
    duplicate = call(client, token, 'task_claim', task_id=queued['id'])

    assert claimed['task']['state'] == 'delivered' and duplicate['error']['code'] == 'conflict'

    progress = call(client, token, 'task_update', task_id=queued['id'], lease_id=claimed['lease_id'], status='progress', percent=50, text='half')
    stale = call(client, token, 'task_update', task_id=queued['id'], lease_id='x' * 32, status='complete')
    no_code = call(client, token, 'task_update', task_id=queued['id'], lease_id=claimed['lease_id'], status='fail')
    done = call(client, token, 'task_update', task_id=queued['id'], lease_id=claimed['lease_id'], status='complete', text='Summary', result_refs=[{'kind': 'note', 'id': 1}])

    assert progress['state'] == 'running' and stale['error']['code'] == 'conflict' and no_code['error']['code'] == 'invalid_value'
    assert done['state'] == 'completed' and done['result_refs'] == [{'kind': 'note', 'id': 1}]


def test_mcp_bridge_grants_and_isolation(client: TestClient) -> None:
    """
    Read only may reply but not claim; another agent's conversation is
    not found; a token without bridge cannot read the inbox.
    """
    reader, reader_id = mcp_agent(client, 'read_only')
    other, _other_id = mcp_agent(client, 'research_assistant')
    chat = client.post(f'{BRIDGE}/conversations', json={'agent_id': reader_id}).json()
    queued = task(client, conversation_id=chat['id'])

    assert call(client, reader, 'bridge_reply', conversation_id=chat['id'], content='hi')['created'] is True
    assert call(client, reader, 'task_claim', task_id=queued['id'])['error']['details']['action'] == 'update'
    assert call(client, other, 'bridge_reply', conversation_id=chat['id'], content='intrude')['error']['code'] == 'not_found'

    no_bridge, _token = issue_token(client, 'no-bridge', grants={'notes': ['read']})

    assert call(client, no_bridge, 'bridge_inbox')['error']['details']['resource'] == 'bridge'


def test_workspace_context_and_inbox_resource(client: TestClient) -> None:
    """
    workspace_context_get answers the shared, redacted view; the inbox
    resource reads the agent's inbox; Bridge events map to its URI.
    """
    token, agent_id = mcp_agent(client)

    assert call(client, token, 'workspace_context_get')['shared'] is False

    chat = conversation(client, None, agent_id=agent_id)

    with client.websocket_connect('/api/v1/ws') as socket:
        socket.receive_json()
        socket.send_json({'op': 'subscribe'})
        socket.send_json({'op': 'context', 'window': 'w', 'version': 1, 'replace': {'module': 'notes', 'page': 'notes', 'open': [{'kind': 'note', 'id': 5}]}})

        received = set()

        while not {'context.ack', 'context.updated'} <= received:
            received.add(socket.receive_json()['type'])

    view = call(client, token, 'workspace_context_get', conversation_id=chat['id'])

    assert view['shared'] is True and view['untrusted'] is True and view['context']['open'] == [{'kind': 'note', 'id': 5}]

    send(client, chat['id'], 'resource check')

    read = rpc(client, 'resources/read', {'uri': BRIDGE_INBOX}, token=token).json()['result']['contents'][0]
    inbox = json.loads(read['text'])

    assert [item['content'] for item in inbox['messages']] == ['resource check']
    assert resource_uris(Event('bridge.message', {'event_id': 1})) == {BRIDGE_INBOX}
    assert resource_uris(Event('bridge.task', {})) == {BRIDGE_INBOX}
    assert BRIDGE_INBOX not in resource_uris(Event('bridge.delta', {}))
