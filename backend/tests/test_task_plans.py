"""
Task plans: an agent's or a model's steps with their states, kept in the
task's progress and shown to the user; a plan replaces the last one, a
report without one keeps it, invalid plans are refused, and a plan never
needs or grants anything.
"""

from fastapi.testclient import TestClient

from app.agents.providers.types import DoneEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from app.core.bridge.plan import MAX_STEPS
from tests.bridge_support import BRIDGE, connect, conversation, task
from tests.provider_support import conversation as provider_conversation, create_provider, install, messages, send, task_done, tasks, wait_for
from tests.test_bridge_tasks import claim


def progress(client: TestClient, task_id: int, headers: dict, **body):
    return client.post(f'{BRIDGE}/tasks/{task_id}/progress', headers=headers, json=body)


def test_a_bridge_agent_publishes_and_updates_its_plan(client: TestClient) -> None:
    """
    The plan is stored with the progress, replaced by a new one and kept
    by reports that do not send one; a plan that is too long or has an
    unknown state is refused.
    """
    agent = connect(client)
    chat = conversation(client, agent)
    created = task(client, conversation_id=chat['id'])
    lease = claim(client, created['id'], agent.headers)['lease_id']

    first = progress(client, created['id'], agent.headers, lease_id=lease, text='planning', plan=[
        {'title': 'Read the login flows', 'state': 'running'},
        {'title': 'Check the redirect parameter', 'state': 'pending'},
    ]).json()

    assert [step['title'] for step in first['progress']['plan']] == ['Read the login flows', 'Check the redirect parameter']

    kept = progress(client, created['id'], agent.headers, lease_id=lease, percent=50).json()

    assert kept['progress']['plan'] == first['progress']['plan'] and kept['progress']['percent'] == 50

    replaced = progress(client, created['id'], agent.headers, lease_id=lease, plan=[
        {'title': 'Read the login flows', 'state': 'done'},
        {'title': 'Check the redirect parameter', 'state': 'running'},
    ]).json()

    assert [step['state'] for step in replaced['progress']['plan']] == ['done', 'running']

    too_long = progress(client, created['id'], agent.headers, lease_id=lease, plan=[{'title': f'step {index}'} for index in range(MAX_STEPS + 1)])
    unknown = progress(client, created['id'], agent.headers, lease_id=lease, plan=[{'title': 'x', 'state': 'approved'}])

    assert too_long.status_code == 422 and unknown.status_code == 422


def test_a_model_shows_its_plan_without_approval_or_tool_rows(client: TestClient) -> None:
    """
    A provider is offered show_plan; calling it puts the plan on the
    turn's task, asks nothing and posts no tool call into the thread.
    """

    adapter = install(client, [
        [ToolCallEvent(ToolCall('call_plan', 'show_plan', {'steps': [{'title': 'List findings', 'state': 'running'}, {'title': 'Summarise', 'state': 'pending'}]})), UsageEvent(10, 2), DoneEvent('tool_calls')],
        [TextDelta('Here is the summary.'), UsageEvent(10, 2), DoneEvent()],
    ])
    chat = provider_conversation(client, create_provider(client))

    send(client, chat['id'], 'Summarise the findings')
    wait_for(lambda: task_done(client))

    names = [spec.name for spec in adapter.requests[0].tools]
    plan = tasks(client)[0]['progress']['plan']
    kinds = {row['type'] for row in messages(client, chat['id'])}

    assert 'show_plan' in names
    assert plan == [{'title': 'List findings', 'state': 'running'}, {'title': 'Summarise', 'state': 'pending'}]
    assert 'tool_call' not in kinds and 'approval_request' not in kinds
    assert '"ok": true' in adapter.requests[1].messages[-1].text


def test_a_malformed_plan_is_answered_not_stored(client: TestClient) -> None:
    """
    An invalid plan from a model is refused in the function result and
    leaves the task without a plan.
    """

    adapter = install(client, [
        [ToolCallEvent(ToolCall('call_plan', 'show_plan', {'steps': 'do everything'})), UsageEvent(10, 2), DoneEvent('tool_calls')],
        [TextDelta('ok'), UsageEvent(10, 2), DoneEvent()],
    ])
    chat = provider_conversation(client, create_provider(client))

    send(client, chat['id'], 'go')
    wait_for(lambda: task_done(client))

    assert 'plan refused' in adapter.requests[1].messages[-1].text
    assert (tasks(client)[0]['progress'] or {}).get('plan') is None
