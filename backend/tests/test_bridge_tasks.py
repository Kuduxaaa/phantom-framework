"""
Bridge tasks: transitions (valid and invalid), claim leases and
duplicate claims, lease expiry with bounded retries, deadlines, cancel,
pause and resume, restart recovery.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.bridge.tasks import FINAL, TRANSITIONS, TaskState, can_move
from tests.bridge_support import BRIDGE, connect, conversation, error, services, task


def claim(client: TestClient, task_id: int, headers: dict, **body) -> dict:
    """
    Claim a task; the answer (task and lease).
    """

    response = client.post(f'{BRIDGE}/tasks/{task_id}/claim', headers=headers, json=body or None)

    assert response.status_code == 200, response.text

    return response.json()


def expire_lease(client: TestClient, task_id: int) -> None:
    """
    Move a task's lease into the past.
    """

    async def move(bridge):
        """
        Rewrite the lease end.
        """

        row = await bridge.work.tasks.get(task_id)
        row.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

        await bridge.work.session.commit()

    services(client, move)


def test_state_machine_rules() -> None:
    """
    Final states are final, paused only resumes to queued, cancel works
    from every open state.
    """

    assert all(not TRANSITIONS[state] for state in FINAL)
    assert can_move('queued', TaskState.DELIVERED) and not can_move('queued', TaskState.COMPLETED)
    assert TRANSITIONS[TaskState.PAUSED] == {TaskState.QUEUED, TaskState.CANCELLED, TaskState.EXPIRED}
    assert all(can_move(state.value, TaskState.CANCELLED) for state in set(TaskState) - FINAL)
    assert not can_move('nonsense', TaskState.QUEUED)


def test_claim_progress_complete_under_a_lease(client: TestClient) -> None:
    """
    Claim gives a lease, a second claim is 409, progress starts and
    renews, a stale lease is 409, completion records results; a final
    task refuses further changes.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    created = task(client, conversation_id=chat['id'], context_refs=[{'kind': 'flow', 'id': 3}])

    assert created['state'] == 'queued' and created['assigned_agent_id'] == agent.agent_id

    claimed = claim(client, created['id'], agent.headers, lease_seconds=30)
    again = client.post(f'{BRIDGE}/tasks/{created["id"]}/claim', headers=agent.headers)

    assert claimed['task']['state'] == 'delivered' and claimed['task']['attempts'] == 1 and len(claimed['lease_id']) == 32
    assert again.status_code == 409 and error(again)['code'] == 'conflict'
    assert 'lease_id' not in claimed['task']

    lease = claimed['lease_id']
    stale = client.post(f'{BRIDGE}/tasks/{created["id"]}/progress', headers=agent.headers, json={'lease_id': 'x' * 32, 'percent': 5})
    running = client.post(f'{BRIDGE}/tasks/{created["id"]}/progress', headers=agent.headers, json={'lease_id': lease, 'percent': 40, 'text': 'reading'}).json()
    more = client.post(f'{BRIDGE}/tasks/{created["id"]}/progress', headers=agent.headers, json={'lease_id': lease, 'percent': 80}).json()

    assert stale.status_code == 409 and error(stale)['details']['reason'] == 'stale_lease'
    assert running['state'] == 'running' and running['started_at'] and running['progress'] == {'percent': 40.0, 'text': 'reading'}
    assert more['progress']['percent'] == 80.0 and more['lease_expires_at'] >= running['lease_expires_at']

    done = client.post(f'{BRIDGE}/tasks/{created["id"]}/complete', headers=agent.headers, json={
        'lease_id': lease, 'result_text': 'Summary written', 'result_refs': [{'kind': 'note', 'id': 9}],
    }).json()

    assert done['state'] == 'completed' and done['result_refs'] == [{'kind': 'note', 'id': 9}] and done['completed_at']

    late = client.post(f'{BRIDGE}/tasks/{created["id"]}/fail', headers=agent.headers, json={'lease_id': lease, 'error': {'code': 'x'}})
    cancel = client.post(f'{BRIDGE}/tasks/{created["id"]}/cancel')

    assert late.status_code == 409 and error(late)['code'] == 'invalid_state'
    assert cancel.status_code == 409 and error(cancel)['details'] == {'task_id': created['id'], 'state': 'completed', 'requested': 'cancelled'}

    history = [event['data']['state'] for event in client.get(f'{BRIDGE}/events/poll').json()['events'] if event['type'] == 'task.updated']

    assert history == ['queued', 'delivered', 'running', 'running', 'completed']


def test_tasks_are_private_to_their_agent(client: TestClient) -> None:
    """
    Another agent cannot see or claim a task; the user cannot claim; an
    agent's own task context references are filtered by its grants.
    """
    alice = connect(client, 'alice')
    bob = connect(client, 'bob', grants={'bridge': ['read', 'create', 'update'], 'notes': ['read']})
    mine = task(client, assigned_agent_id=alice.agent_id)
    for_bob = task(client, assigned_agent_id=bob.agent_id, context_refs=[{'kind': 'flow', 'id': 1}, {'kind': 'note', 'id': 2}])

    assert client.get(f'{BRIDGE}/tasks/{mine["id"]}', headers=bob.headers).status_code == 404
    assert client.post(f'{BRIDGE}/tasks/{mine["id"]}/claim', headers=bob.headers).status_code == 404
    assert error(client.post(f'{BRIDGE}/tasks/{mine["id"]}/claim'))['details'] == {'reason': 'agent_identity'}

    seen = client.get(f'{BRIDGE}/tasks/{for_bob["id"]}', headers=bob.headers).json()

    assert seen['context_refs'] == [{'kind': 'note', 'id': 2}]
    assert [item['id'] for item in client.get(f'{BRIDGE}/tasks', params={}, headers=bob.headers).json()] == [for_bob['id']]


def test_lease_expiry_requeues_then_fails_after_max_attempts(client: TestClient) -> None:
    """
    An expired lease returns the task to queued; the old lease is stale;
    after max_attempts claims the task fails with lease_expired.
    """
    agent = connect(client)
    created = task(client, assigned_agent_id=agent.agent_id, max_attempts=2)
    first = claim(client, created['id'], agent.headers)

    expire_lease(client, created['id'])

    assert services(client, lambda bridge: bridge.sweeps.sweep())['leases'] == 1

    requeued = client.get(f'{BRIDGE}/tasks/{created["id"]}').json()
    stale = client.post(f'{BRIDGE}/tasks/{created["id"]}/complete', headers=agent.headers, json={'lease_id': first['lease_id']})

    assert requeued['state'] == 'queued' and requeued['state_reason'] == 'lease_expired' and requeued['lease_expires_at'] is None
    assert stale.status_code == 409

    second = claim(client, created['id'], agent.headers)

    assert second['task']['attempts'] == 2 and second['lease_id'] != first['lease_id']

    expire_lease(client, created['id'])
    services(client, lambda bridge: bridge.sweeps.sweep())

    failed = client.get(f'{BRIDGE}/tasks/{created["id"]}').json()

    assert failed['state'] == 'failed' and failed['error']['code'] == 'lease_expired'


def test_deadline_cancel_pause_and_resume(client: TestClient) -> None:
    """
    A past deadline expires the task; the user pauses and resumes; the
    requesting agent may cancel its own task, another agent may not.
    """
    agent = connect(client)
    other = connect(client, 'other')

    past = task(client, deadline_at='2020-01-01T00:00:00Z', expect=422)

    assert past['error']['details']['field'] == 'deadline_at'

    soon = task(client, assigned_agent_id=agent.agent_id, deadline_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())

    async def overdue(bridge):
        """
        Move the deadline into the past.
        """

        row = await bridge.tasks.tasks.get(soon['id'])
        row.deadline_at = datetime.now(timezone.utc) - timedelta(seconds=1)

        await bridge.tasks.session.commit()

    services(client, overdue)

    assert services(client, lambda bridge: bridge.sweeps.sweep())['deadlines'] == 1
    assert client.get(f'{BRIDGE}/tasks/{soon["id"]}').json()['state'] == 'expired'

    paused_task = task(client, assigned_agent_id=agent.agent_id)
    lease = claim(client, paused_task['id'], agent.headers)['lease_id']
    agent_pause = client.post(f'{BRIDGE}/tasks/{paused_task["id"]}/pause', headers=agent.headers)
    paused = client.post(f'{BRIDGE}/tasks/{paused_task["id"]}/pause').json()
    after_pause = client.post(f'{BRIDGE}/tasks/{paused_task["id"]}/progress', headers=agent.headers, json={'lease_id': lease})
    resumed = client.post(f'{BRIDGE}/tasks/{paused_task["id"]}/resume').json()

    assert agent_pause.status_code == 403
    assert paused['state'] == 'paused' and paused['state_reason'] == 'user'
    assert after_pause.status_code == 409 and error(after_pause)['details']['state'] == 'paused'
    assert resumed['state'] == 'queued'

    own = task(client, headers=agent.headers, action='self-check')

    assert own['requested_by'] == {'kind': 'agent', 'agent_id': agent.agent_id} and own['assigned_agent_id'] == agent.agent_id
    assert client.post(f'{BRIDGE}/tasks/{own["id"]}/cancel', headers=other.headers).status_code == 404

    cancelled = client.post(f'{BRIDGE}/tasks/{own["id"]}/cancel', headers=agent.headers).json()

    assert cancelled['state'] == 'cancelled' and cancelled['cancel_requested_at'] and cancelled['state_reason'] == 'user'


def test_restart_recovery_pauses_sensitive_and_requeues_the_rest(client: TestClient) -> None:
    """
    After a restart: non-sensitive delivered and running tasks are
    queued again, sensitive ones paused (restart), streams that were open
    fail, overdue tasks expire.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    plain = task(client, assigned_agent_id=agent.agent_id)
    sensitive = task(client, assigned_agent_id=agent.agent_id, sensitive=True)
    running = task(client, assigned_agent_id=agent.agent_id)
    overdue = task(client, assigned_agent_id=agent.agent_id, deadline_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat())

    claim(client, plain['id'], agent.headers)
    claim(client, sensitive['id'], agent.headers)

    lease = claim(client, running['id'], agent.headers)['lease_id']

    client.post(f'{BRIDGE}/tasks/{running["id"]}/progress', headers=agent.headers, json={'lease_id': lease})

    streamed = client.post(
        f'{BRIDGE}/conversations/{chat["id"]}/messages',
        headers = {**agent.headers, 'Idempotency-Key': 's1'},
        json    = {'streaming': True},
    ).json()

    async def overdue_now(bridge):
        """
        Move a deadline into the past.
        """

        row = await bridge.tasks.tasks.get(overdue['id'])
        row.deadline_at = datetime.now(timezone.utc) - timedelta(seconds=1)

        await bridge.tasks.session.commit()

    services(client, overdue_now)

    counts = client.portal.call(client.app.state.container.bridge.recover)

    assert counts['tasks_requeued'] == 2 and counts['tasks_paused'] == 1 and counts['messages_failed'] == 1 and counts['deadlines'] == 1

    states = {item['id']: (item['state'], item['state_reason']) for item in client.get(f'{BRIDGE}/tasks', params={}).json()}

    assert states[plain['id']] == ('queued', 'restart') and states[running['id']] == ('queued', 'restart')
    assert states[sensitive['id']] == ('paused', 'restart') and states[overdue['id']] == ('expired', 'deadline')

    message = client.get(f'{BRIDGE}/conversations/{chat["id"]}/messages').json()['items'][0]

    assert message['id'] == streamed['id'] and message['delivery'] == 'failed' and message['failed_reason'] == 'interrupted'
