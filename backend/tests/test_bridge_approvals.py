"""
Bridge approvals (only the user decides; expiry) and what an
authorization change does to an agent's work.
"""

from datetime import datetime, timedelta, timezone

import pytest

from fastapi.testclient import TestClient

from tests.bridge_support import BRIDGE, connect, conversation, error, send, services, task


def running_task(client: TestClient, agent, conversation_id: int) -> tuple:
    """
    A task the agent claimed and started; (task id, lease).
    """

    created = task(client, conversation_id=conversation_id)
    lease = client.post(f'{BRIDGE}/tasks/{created["id"]}/claim', headers=agent.headers).json()['lease_id']

    client.post(f'{BRIDGE}/tasks/{created["id"]}/progress', headers=agent.headers, json={'lease_id': lease, 'percent': 10})

    return created['id'], lease


def test_approval_request_and_user_decision(client: TestClient) -> None:
    """
    The agent asks under its lease (task awaiting approval, request
    message in the conversation); the agent cannot decide; the user
    approves, the task runs again and a response message is posted.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    task_id, lease = running_task(client, agent, chat['id'])

    stale = client.post(f'{BRIDGE}/approvals', headers=agent.headers, json={'task_id': task_id, 'lease_id': 'x' * 32, 'operation': 'replay'})

    assert stale.status_code == 409

    requested = client.post(f'{BRIDGE}/approvals', headers=agent.headers, json={
        'task_id':   task_id,
        'lease_id':  lease,
        'operation': 'Replay request #812 with a modified token',
        'resources': [{'kind': 'flow', 'id': 812}],
        'grant':     'testing.execute',
        'reason':    'To confirm the IDOR',
    }).json()

    assert requested['state'] == 'pending' and requested['requested_by'] == {'kind': 'agent', 'agent_id': agent.agent_id}
    assert client.get(f'{BRIDGE}/tasks/{task_id}').json()['state'] == 'awaiting_approval'

    message = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()['items'][-1]

    assert message['id'] == requested['message_id'] and message['type'] == 'approval_request'
    assert 'testing.execute' in message['content'] and message['refs'] == [{'kind': 'flow', 'id': 812}]

    refused = client.post(f'{BRIDGE}/approvals/{requested["id"]}', headers=agent.headers, json={'decision': 'approve'})

    assert refused.status_code == 403 and error(refused)['details']['reason'] == 'user_only'

    decided = client.post(f'{BRIDGE}/approvals/{requested["id"]}', json={'decision': 'approve', 'note': 'go ahead'}).json()
    twice = client.post(f'{BRIDGE}/approvals/{requested["id"]}', json={'decision': 'deny'})

    assert decided['state'] == 'approved' and decided['decided_by'] == 'user' and twice.status_code == 409

    resumed = client.get(f'{BRIDGE}/tasks/{task_id}').json()
    reply = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages', headers=agent.headers).json()['items'][-1]

    assert resumed['state'] == 'running' and resumed['state_reason'] == 'approved'
    assert reply['type'] == 'approval_response' and reply['sender']['kind'] == 'user' and reply['delivery'] == 'delivered'

    done = client.post(f'{BRIDGE}/tasks/{task_id}/complete', headers=agent.headers, json={'lease_id': lease})

    assert done.json()['state'] == 'completed'

    types = [event['type'] for event in client.get(f'{BRIDGE}/events/poll', headers=agent.headers).json()['events']]

    assert 'approval.requested' in types and 'approval.decided' in types


def test_pending_approvals_expire_and_fail_their_task(client: TestClient) -> None:
    """
    An unanswered request expires and its task fails (approval_expired);
    the user can no longer decide it.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    task_id, lease = running_task(client, agent, chat['id'])
    requested = client.post(f'{BRIDGE}/approvals', headers=agent.headers, json={'task_id': task_id, 'lease_id': lease, 'operation': 'x', 'expires_in': 60}).json()

    async def lapse(bridge):
        """
        Move the expiry into the past.
        """

        row = await bridge.approvals.approvals.get(requested['id'])
        row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

        await bridge.approvals.session.commit()

    services(client, lapse)

    assert services(client, lambda bridge: bridge.sweeps.sweep())['approvals'] == 1

    expired = client.get(f'{BRIDGE}/approvals/{requested["id"]}').json()
    failed = client.get(f'{BRIDGE}/tasks/{task_id}').json()

    assert expired['state'] == 'expired' and failed['state'] == 'failed' and failed['error']['code'] == 'approval_expired'
    assert client.post(f'{BRIDGE}/approvals/{requested["id"]}', json={'decision': 'approve'}).status_code == 409


@pytest.mark.parametrize('change', ['revoke', 'rotate', 'grants', 'disconnect'])
def test_authorization_change_stops_the_agents_work(client: TestClient, change: str) -> None:
    """
    Revoking, rotating, editing grants or disconnecting cancels open
    tasks (authorization_changed), expires pending approvals and fails
    queued messages; other agents keep their work.
    """
    agent = connect(client)
    bystander = connect(client, 'bystander')
    chat = conversation(client, agent)
    other_chat = conversation(client, bystander)
    task_id, lease = running_task(client, agent, chat['id'])
    queued_task = task(client, conversation_id=chat['id'])
    approval = client.post(f'{BRIDGE}/approvals', headers=agent.headers, json={'conversation_id': chat['id'], 'operation': 'x'}).json()
    waiting = send(client, chat['id'], 'still queued')
    kept = send(client, other_chat['id'], 'for the bystander')
    kept_task = task(client, conversation_id=other_chat['id'])

    if change == 'revoke':
        client.post(f'/api/v1/connections/tokens/{agent.token_id}/revoke')
    elif change == 'rotate':
        client.post(f'/api/v1/connections/tokens/{agent.token_id}/rotate')
    elif change == 'grants':
        client.patch(f'/api/v1/connections/tokens/{agent.token_id}', json={'grants': {'bridge': ['read']}})
    else:
        client.post(f'/api/v1/connections/agents/{agent.agent_id}/disconnect')

    for cancelled in (task_id, queued_task['id']):
        state = client.get(f'{BRIDGE}/tasks/{cancelled}').json()
        assert (state['state'], state['state_reason']) == ('cancelled', 'authorization_changed')

    assert client.get(f'{BRIDGE}/approvals/{approval["id"]}').json()['state'] == 'expired'

    messages = {item['id']: item for item in client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()['items']}

    assert messages[waiting['id']]['delivery'] == 'failed' and messages[waiting['id']]['failed_reason'] == 'authorization_changed'
    assert client.get(f'{BRIDGE}/tasks/{kept_task["id"]}').json()['state'] == 'queued'
    assert client.get(f'{BRIDGE}/conversations/{other_chat["id"]}/messages').json()['items'][-1]['delivery'] == kept['delivery'] == 'queued'

    if change == 'disconnect':
        statuses = [event['data'] for event in client.get(f'{BRIDGE}/events/poll').json()['events'] if event['type'] == 'agent.status']
        assert statuses[-1] == {'agent_id': agent.agent_id, 'status': 'disconnected'}

    retry = client.post(f'{BRIDGE}/messages/{waiting["id"]}/retry').json()

    assert retry['delivery'] == 'queued'
