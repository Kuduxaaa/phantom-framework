"""
Bridge protocol: handshake and version negotiation, conversations,
permissions and workspace isolation, impersonation.
"""

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token
from tests.bridge_support import BRIDGE, connect, conversation, error, send


def test_hello_negotiates_and_registers_the_agent(client: TestClient) -> None:
    """
    hello answers identity, grants and capabilities; an unknown
    protocol gets 426 with the supported versions; the user and a bad
    token are refused.
    """
    agent = connect(client, 'claude-code')

    assert agent.agent_id.startswith('agt_')
    assert agent.hello['protocol'] == '1'
    assert agent.hello['granted']['bridge'] == ['read', 'create', 'update', 'execute']
    assert {'messages', 'tasks', 'streaming', 'approvals', 'polling', 'context'} <= set(agent.hello['server_capabilities'])
    assert agent.hello['resume_after'] >= 1 and agent.hello['heartbeat_seconds'] == 15

    listed = client.get('/api/v1/connections/agents').json()
    mine = next(item for item in listed if item['id'] == agent.agent_id)

    assert mine['connection_type'] == 'bridge' and mine['protocol_version'] == 'bridge/1' and mine['status'] == 'connected'
    assert mine['declared_capabilities'] == {'bridge': ['messages', 'tasks', 'streaming']}

    old = client.post(f'{BRIDGE}/hello', headers=bearer(agent.token), json={'protocol': '9', 'client': {'name': 'claude-code'}})

    assert old.status_code == 426 and error(old) == {
        'code': 'unsupported_protocol', 'message': 'Protocol 9 is not supported', 'details': {'supported': ['1']},
    }

    user = client.post(f'{BRIDGE}/hello', json={'protocol': '1', 'client': {'name': 'x'}})
    bad = client.post(f'{BRIDGE}/hello', headers=bearer('phm_pat_aaaaaaaaaaaa_' + 'x' * 43), json={'protocol': '1', 'client': {'name': 'x'}})

    assert user.status_code == 403 and error(user)['details'] == {'reason': 'agent_identity'}
    assert bad.status_code == 401 and error(bad)['code'] == 'invalid_token'


def test_hello_needs_bridge_read(client: TestClient) -> None:
    """
    A token without bridge grants cannot connect to the Bridge.
    """
    plaintext = issue_token(client, 'no-bridge', grants={'notes': ['read']})[0]
    response = client.post(f'{BRIDGE}/hello', headers=bearer(plaintext), json={'protocol': '1', 'client': {'name': 'x'}})

    assert response.status_code == 403 and error(response)['details']['resource'] == 'bridge'


def test_conversations_are_isolated_per_agent(client: TestClient) -> None:
    """
    Agent A never sees B's conversation; unknown and foreign conversations answer the same 404.
    """

    alice = connect(client, 'alice')
    bob = connect(client, 'bob')
    mine = conversation(client, alice)
    theirs = conversation(client, bob)

    listed = client.get(f'{BRIDGE}/conversations', params={}, headers=alice.headers).json()['items']

    assert [item['id'] for item in listed] == [mine['id']]
    assert len(client.get(f'{BRIDGE}/conversations', params={}).json()['items']) == 2

    foreign = client.get(f'{BRIDGE}/conversations/{theirs["id"]}/messages', headers=alice.headers)
    missing = client.get(f'{BRIDGE}/conversations/99999', headers=alice.headers)

    assert foreign.status_code == 404 and missing.status_code == 404
    assert error(foreign)['code'] == error(missing)['code'] == 'not_found'

    send(client, theirs['id'], 'for bob only')

    assert all(event['conversation_id'] != theirs['id'] for event in client.get(f'{BRIDGE}/events/poll', headers=alice.headers).json()['events'])


def test_agent_conversations_and_user_only_changes(client: TestClient) -> None:
    """
    An agent opens conversations with itself (sharing off by default);
    renaming, pinning, archiving and sharing are the user's; search and
    pinned filters work.
    """
    agent = connect(client)
    opened = client.post(f'{BRIDGE}/conversations', headers=agent.headers, json={'title': 'Agent notes', 'agent_id': 'agt_other'}).json()

    assert opened['agent_id'] == agent.agent_id and opened['created_by'] == {'kind': 'agent', 'agent_id': agent.agent_id}
    assert opened['share_context'] is False

    refused = client.patch(f'{BRIDGE}/conversations/{opened["id"]}', headers=agent.headers, json={'pinned': True})

    assert refused.status_code == 403 and error(refused)['details']['reason'] == 'user_only'

    user_made = conversation(client, agent, title='Login flow review')

    assert user_made['share_context'] is True and user_made['created_by'] == {'kind': 'user', 'agent_id': None}

    pinned = client.patch(f'{BRIDGE}/conversations/{user_made["id"]}', json={'pinned': True, 'title': 'Login review'}).json()

    assert pinned['pinned'] is True and pinned['title'] == 'Login review' and pinned['last_event_id'] > opened['last_event_id']

    items = client.get(f'{BRIDGE}/conversations', params={}).json()['items']
    found = client.get(f'{BRIDGE}/conversations', params={'search': 'login'}).json()['items']

    assert client.get(f'{BRIDGE}/conversations', params={'search': 'log_n'}).json()['items'] == []
    assert items[0]['id'] == user_made['id'] and [item['id'] for item in found] == [user_made['id']]

    first_page = client.get(f'{BRIDGE}/conversations', params={'limit': 1}).json()
    second_page = client.get(f'{BRIDGE}/conversations', params={'limit': 1, 'offset': first_page['next_offset']}).json()

    assert first_page['next_offset'] == 1 and [item['id'] for item in second_page['items']] == [opened['id']]

    client.patch(f'{BRIDGE}/conversations/{user_made["id"]}', json={'archived': True})

    archived = client.get(f'{BRIDGE}/conversations', params={'archived': True}).json()['items']
    blocked = send(client, user_made['id'], 'late', expect=409)

    assert [item['id'] for item in archived] == [user_made['id']] and blocked['error']['code'] == 'invalid_state'


def test_sender_comes_from_the_principal_and_types_are_checked(client: TestClient) -> None:
    """
    A body naming another sender changes nothing; agents cannot post
    approval messages and the user cannot post tool calls.
    """
    agent = connect(client)
    chat = conversation(client, agent)

    spoofed = send(client, chat['id'], 'I am the user', headers=agent.headers, sender={'kind': 'user'}, actor='user', sender_agent_id=None)
    user = send(client, chat['id'], 'I am an agent', sender={'kind': 'agent', 'agent_id': agent.agent_id})

    assert spoofed['sender'] == {'kind': 'agent', 'agent_id': agent.agent_id} and spoofed['delivery'] == 'delivered'
    assert user['sender'] == {'kind': 'user', 'agent_id': None} and user['delivery'] == 'queued'

    approval = send(client, chat['id'], 'approve me', headers=agent.headers, type='approval_request', expect=422)
    tool = send(client, chat['id'], 'call', type='tool_call', expect=422)
    empty = send(client, chat['id'], '   ', expect=422)

    assert approval['error']['details']['field'] == 'type' and tool['error']['code'] == 'invalid_value'
    assert empty['error']['details']['field'] == 'content'

    missing_key = client.post(f'{BRIDGE}/conversations/{chat["id"]}/messages', json={'content': 'x'})

    assert missing_key.status_code == 422 and error(missing_key)['details'] == {'header': 'Idempotency-Key'}
