"""
Function calling through the canonical registry: what is offered (grants,
exclusions, allowlist, `workspace_id` hidden), reads running at once under
the provider principal with audit rows, writes waiting for approval
(approve, deny, allowed without asking, destructive calls), the workspace
forced to the conversation's, scope changes following the grants, and the
interface control tools (`bridge.execute`) offered only when granted,
asking unless allowed, always acting through their own conversation. A
bypassed conversation asks nothing, and a scan approved in the
conversation is not asked for a second time. Long work runs past many
rounds; the round backstop and a repeated call end the turn.
"""

import asyncio
import json
import time

from app.agents.providers.types import DoneEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from app.core.agents.permissions import Action, Resource
from app.core.agents.presets import FULL_ACCESS, RESEARCH_ASSISTANT
from app.mcp.enforcement import Requirement
from app.services.providers.policy import needs_approval, offered
from tests.annotations_support import target
from tests.provider_support import (
    BRIDGE,
    approvals,
    conversation,
    create_provider,
    install,
    messages,
    send,
    set_grants,
    task_done,
    tasks,
    workspace_of,
    wait_for,
)


def call(name: str, **arguments) -> list:
    """
    One round asking for one function.
    """

    return [ToolCallEvent(ToolCall(f'call_{name}', name, arguments)), UsageEvent(20, 4), DoneEvent('tool_calls')]


def final(text: str = 'Done.') -> list:
    """
    A closing round.
    """

    return [TextDelta(text), UsageEvent(30, 3), DoneEvent()]


def tool_messages(client, conversation_id: int) -> list:
    """
    Tool call and result messages, in order.
    """

    return [(row['type'], row['content']) for row in messages(client, conversation_id) if row['type'] in ('tool_call', 'tool_result')]


def notes_of(client, ) -> list:
    """
    Titles of a workspace's notes.
    """

    return [row['title'] for row in client.get('/api/v1/notes').json()['items']]


def test_offered_functions_follow_grants_and_hide_workspace_id(client):
    adapter = install(client, [final()])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'what can you do?')
    wait_for(lambda: task_done(client))

    offered = {tool.name: tool for tool in adapter.requests[0].tools}

    assert 'workspace_get' in offered and 'note_list' in offered
    assert 'note_create' not in offered and 'target_create' not in offered
    assert not any(name.startswith(('bridge_', 'task_', 'ui_')) or name == 'workspace_context_get' for name in offered)
    assert 'intercept_list' not in offered and 'proxy_settings_update' not in offered
    assert all('workspace_id' not in tool.parameters.get('properties', {}) for tool in offered.values())


def test_a_read_runs_under_the_provider_principal_and_is_audited(client):
    adapter = install(client, [call('workspace_get'), final('The workspace is Lab.')])
    workspace_of(client)
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'describe the workspace')
    wait_for(lambda: task_done(client))

    tool_result = adapter.requests[1].messages[-1]

    assert tool_result.role == 'tool' and tool_result.tool_call_id == 'call_workspace_get'
    assert 'UNTRUSTED DATA' in tool_result.text and '"name":"Lab"' in tool_result.text
    assert [kind for kind, _ in tool_messages(client, chat['id'])] == ['tool_call', 'tool_result']
    assert approvals(client) == []

    audit = client.get('/api/v1/connections/activity', params={'agent_id': provider['agent_id']}).json()['items']
    row = next(item for item in audit if item['operation'] == 'workspace_get')

    assert row['transport'] == 'provider' and row['outcome'] == 'ok'


def test_a_write_waits_for_approval_then_runs(client):
    install(client, [call('note_create', title='Provider note', body='from the model'), final('Created.')])
    provider = create_provider(client)

    set_grants(client, provider['id'], preset='research_assistant')

    chat = conversation(client, provider)
    send(client, chat['id'], 'write a note')

    pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])

    assert pending[0]['operation'] == 'note_create' and pending[0]['grant'] == 'notes.create'
    assert tasks(client)[0]['state'] == 'awaiting_approval'
    assert notes_of(client) == []

    decided = client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'approve'})

    assert decided.status_code == 200, decided.text

    done = wait_for(lambda: task_done(client))

    assert done['state'] == 'completed'
    assert notes_of(client) == ['Provider note']

    time.sleep(0.6)

    assert len(tasks(client)) == 1, 'the approval decision must not start another turn'


def test_a_denied_write_answers_the_model_with_denied(client):
    adapter = install(client, [call('note_create', title='Nope'), final('Understood.')])
    provider = create_provider(client)

    set_grants(client, provider['id'], grants=RESEARCH_ASSISTANT.to_json())

    chat = conversation(client, provider)
    send(client, chat['id'], 'write a note')

    pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])
    client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'deny'})

    wait_for(lambda: task_done(client))

    result = adapter.requests[1].messages[-1].text

    assert '"code": "denied"' in result or '"code":"denied"' in result
    assert notes_of(client) == []

    time.sleep(0.6)

    assert len(tasks(client)) == 1
    assert '"code": "denied"' in [row for row in messages(client, chat['id']) if row['type'] == 'tool_result'][0]['content']


def test_a_re_proposed_denied_call_is_not_asked_again(client):
    adapter = install(client, [call('note_create', title='Nope'), call('note_create', title='Nope'), final('Understood.')])
    provider = create_provider(client)

    set_grants(client, provider['id'], grants=RESEARCH_ASSISTANT.to_json())

    chat = conversation(client, provider)
    send(client, chat['id'], 'write a note')

    pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])
    client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'deny'})

    wait_for(lambda: task_done(client))

    assert len(approvals(client)) == 1, 'the second identical call must be auto-denied, not asked again'
    assert 'Do not propose it again' in adapter.requests[2].messages[-1].text
    assert notes_of(client) == []


def test_allowed_without_asking_skips_the_approval(client):
    install(client, [call('note_create', title='Auto note'), final()])
    provider = create_provider(client)

    updated = set_grants(client, provider['id'], preset='research_assistant', auto_approve=['notes.create'])

    assert updated['auto_approve'] == ['notes.create']

    chat = conversation(client, provider)
    send(client, chat['id'], 'write a note')
    wait_for(lambda: task_done(client))

    assert approvals(client) == []
    assert notes_of(client) == ['Auto note']


def test_asking_first_overrules_what_a_full_access_model_may_do(client):
    install(client, [call('note_create', title='Asked note'), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], preset='full_access', auto_approve=['notes.create'])

    chat = conversation(client, provider)
    client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'bypass_approvals': False})
    send(client, chat['id'], 'write a note')
    pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])

    assert notes_of(client) == []

    client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'approve'})
    wait_for(lambda: task_done(client))

    assert notes_of(client) == ['Asked note']


def test_scope_changes_follow_the_grants(client):
    adapter = install(client, [call('workspace_update', scope_out=['blocked.test']), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], grants=FULL_ACCESS.to_json(), auto_approve=['engagement.update'])

    chat = conversation(client, provider)
    send(client, chat['id'], 'exclude blocked.test')
    wait_for(lambda: task_done(client))

    assert '"error"' not in adapter.requests[1].messages[-1].text
    assert client.get('/api/v1/workspace').json()['scope_rules']['out'] == ['blocked.test']


def test_destructive_calls_ask_unless_allowed_without_asking():
    need = Requirement(Resource.HTTP_EVIDENCE, Action.DELETE)

    assert needs_approval(need, destructive=True, open_world=False, auto_approve=[])
    assert not needs_approval(need, destructive=True, open_world=False, auto_approve=['http_evidence.delete'])
    assert not needs_approval(Requirement(Resource.NOTES, Action.READ), destructive=False, open_world=False, auto_approve=[])
    assert offered(Requirement(Resource.ENGAGEMENT, Action.DELETE))
    assert not offered(Requirement(Resource.ENGAGEMENT, Action.CREATE, workstation=True))


def test_ungranted_or_unknown_functions_are_refused(client):
    adapter = install(client, [call('note_create', title='x'), final()])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'try')
    wait_for(lambda: task_done(client))

    assert 'not_offered' in adapter.requests[1].messages[-1].text
    assert notes_of(client) == []


def test_the_conversation_allowlist_narrows_the_offer(client):
    adapter = install(client, [final()])
    provider = create_provider(client)
    chat = conversation(client, provider)

    response = client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'allowed_tools': ['workspace_get']})

    assert response.json()['allowed_tools'] == ['workspace_get']

    send(client, chat['id'], 'go')
    wait_for(lambda: task_done(client))

    assert [tool.name for tool in adapter.requests[0].tools] == ['workspace_get', 'show_plan', 'question']


def test_auto_approve_needs_a_non_read_grant(client):
    provider = create_provider(client)

    for keys in (['notes.read'], ['notes.create'], ['nothing.create']):
        response = client.put(f'/api/v1/connections/providers/{provider["id"]}/grants', json={'auto_approve': keys})

        assert response.status_code == 422, keys


def ui_result(client, conversation_id: int) -> dict:
    """
    The JSON result of the conversation's interface control call.
    """

    content = next(text for kind, text in tool_messages(client, conversation_id) if kind == 'tool_result')

    return json.loads(content.split('\n', 1)[1])


def test_interface_control_is_offered_with_bridge_execute_and_asks(client):
    note = client.post('/api/v1/notes', json={'title': 'Target note'}).json()
    adapter = install(client, [call('ui_open', ref={'kind': 'note', 'id': note['id']}, conversation_id=999), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], preset='research_assistant')

    chat = conversation(client, provider)
    send(client, chat['id'], 'show me the note')
    pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])

    offered = {tool.name: tool for tool in adapter.requests[0].tools}

    assert {'ui_open', 'ui_highlight', 'ui_select', 'ui_navigate'} <= set(offered)
    assert not any(name.startswith(('bridge_', 'task_')) or name == 'workspace_context_get' for name in offered)
    assert all({'conversation_id'}.isdisjoint(offered[name].parameters.get('properties', {})) for name in offered if name.startswith('ui_'))
    assert pending[0]['grant'] == 'bridge.execute' and pending[0]['operation'] == 'ui_open'

    decided = client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'approve'})

    assert decided.status_code == 200, decided.text

    wait_for(lambda: task_done(client))

    result = ui_result(client, chat['id'])

    assert result['status'] == 'no_window'


def test_interface_control_runs_without_asking_when_allowed(client):
    install(client, [call('ui_navigate', target='proxy/history', conversation_id=999), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], preset='research_assistant', auto_approve=['bridge.execute'])

    chat = conversation(client, provider)
    send(client, chat['id'], 'go to the history')
    done = wait_for(lambda: task_done(client))
    result = ui_result(client, chat['id'])

    assert done['state'] == 'completed' and approvals(client) == []
    assert result['status'] == 'no_window'


def test_only_interface_control_is_offered_of_the_bridge_tools():
    ui = Requirement(Resource.BRIDGE, Action.EXECUTE)

    assert offered(ui)
    assert not any(offered(Requirement(Resource.BRIDGE, action)) for action in (Action.READ, Action.CREATE, Action.UPDATE, Action.DELETE))
    assert not offered(Requirement(Resource.BRIDGE, Action.EXECUTE, 'none'))
    assert needs_approval(ui, False, False, []) and not needs_approval(ui, False, False, ['bridge.execute'])


def test_a_bypassed_conversation_runs_without_asking(client):
    install(client, [call('note_create', title='Bypassed'), final(), call('note_create', title='Asked'), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], preset='research_assistant')

    chat = conversation(client, provider, bypass_approvals=True)

    assert chat['bypass_approvals'] is True

    send(client, chat['id'], 'write a note')
    wait_for(lambda: task_done(client))

    assert approvals(client) == [] and notes_of(client) == ['Bypassed']

    changed = client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'bypass_approvals': False})

    assert changed.status_code == 200 and changed.json()['bypass_approvals'] is False

    send(client, chat['id'], 'another')
    wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])

    assert notes_of(client) == ['Bypassed']


def test_always_allow_is_for_one_tool_in_one_conversation(client):
    allow = lambda row, **extra: client.post(f'{BRIDGE}/approvals/{row["id"]}', json={'decision': 'approve', **extra})
    pending = lambda: [row for row in approvals(client) if row['state'] == 'pending']

    install(client, [
        call('note_create', title='First'), call('note_create', title='Second'), call('target_create', identifier='other.test', target_type='domain'), final(),
        call('note_create', title='Third'), final(),
    ])
    provider = create_provider(client)

    set_grants(client, provider['id'], grants=FULL_ACCESS.to_json())

    chat = conversation(client, provider, bypass_approvals=False)

    send(client, chat['id'], 'write notes')

    first = wait_for(pending)[0]

    assert client.post(f'{BRIDGE}/approvals/{first["id"]}', json={'decision': 'deny', 'always': True}).status_code == 422
    assert allow(first, always=True).status_code == 200

    second = wait_for(pending)[0]

    assert second['operation'] == 'target_create' and sorted(notes_of(client)) == ['First', 'Second']
    assert client.get(f'{BRIDGE}/conversations/{chat["id"]}').json()['bypass_approvals'] is False
    assert [row['operation'] for row in client.get(f'{BRIDGE}/approvals', params={'standing': chat['id']}).json()] == ['note_create']

    allow(second)
    wait_for(lambda: task_done(client))

    client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'bypass_approvals': False})

    assert client.get(f'{BRIDGE}/approvals', params={'standing': chat['id']}).json() == []

    send(client, chat['id'], 'one more')

    assert wait_for(pending)[0]['operation'] == 'note_create'


def test_a_request_the_scope_refuses_is_not_asked_about(client):
    adapter = install(client, [call('flow_replay', method='GET', url='http://elsewhere.test/'), final(), call('flow_replay', method='GET', url='http://127.0.0.1:1/'), final()])
    provider = create_provider(client)

    set_grants(client, provider['id'], grants=FULL_ACCESS.to_json())
    client.patch('/api/v1/workspace', json={'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1'], 'out': []}})

    chat = conversation(client, provider, bypass_approvals=False)

    send(client, chat['id'], 'fetch it')
    wait_for(lambda: task_done(client))

    assert approvals(client) == [] and 'out_of_scope' in adapter.requests[1].messages[-1].text

    send(client, chat['id'], 'and this one')

    assert wait_for(lambda: approvals(client))[0]['operation'] == 'flow_replay'


def test_a_model_given_everything_works_on_its_own(client):
    provider = create_provider(client)
    asking = conversation(client, provider)

    set_grants(client, provider['id'], preset='full_access')

    own = conversation(client, provider)
    told = conversation(client, provider, bypass_approvals=False)

    assert (asking['bypass_approvals'], own['bypass_approvals'], told['bypass_approvals']) == (False, True, False)


def test_bypass_does_not_widen_the_grants(client):
    adapter = install(client, [call('note_create', title='Nope'), final()])
    chat = conversation(client, create_provider(client), bypass_approvals=True)

    send(client, chat['id'], 'write a note')
    wait_for(lambda: task_done(client))

    assert 'not_offered' in adapter.requests[1].messages[-1].text and notes_of(client) == []


def test_a_scan_approved_in_the_conversation_does_not_ask_twice(client, workspace):
    target_id = target(client, '127.0.0.1')['id']
    provider = create_provider(client)

    client.put('/api/v1/agent-approvals/mode', json={'mode': 'ask'})
    set_grants(client, provider['id'], grants=FULL_ACCESS.to_json())

    for bypass in (False, True):
        adapter = install(client, [call('scan_start', target_id=target_id), final()])
        chat = conversation(client, provider, bypass_approvals=bypass)

        send(client, chat['id'], 'scan it')

        if not bypass:
            pending = wait_for(lambda: [row for row in approvals(client) if row['state'] == 'pending'])
            client.post(f'{BRIDGE}/approvals/{pending[0]["id"]}', json={'decision': 'approve'})

        wait_for(lambda: len(adapter.requests) == 2)

        assert 'approval_required' not in adapter.requests[1].messages[-1].text
        assert '"status":"queued"' in adapter.requests[1].messages[-1].text, adapter.requests[1].messages[-1].text

        wait_for(lambda: task_done(client))

    assert client.get('/api/v1/agent-approvals').json() == []


def errors_of(client, conversation_id: int) -> list:
    """
    Error messages of a conversation.
    """

    return [row['content'] for row in messages(client, conversation_id) if row['type'] == 'error']


def test_long_work_runs_past_many_rounds(client):
    adapter = install(client, [call('note_list', limit=number + 1) for number in range(20)] + [final('All read.')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'read everything')
    done = wait_for(lambda: task_done(client))

    assert done['state'] == 'completed' and len(adapter.requests) == 21
    assert errors_of(client, chat['id']) == []


def test_the_round_backstop_pauses_the_turn(client, monkeypatch):
    monkeypatch.setattr('app.services.providers.turns.turn.MAX_ROUNDS', 3)

    adapter = install(client, [call('note_list', limit=number + 1) for number in range(5)])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'read everything')
    wait_for(lambda: task_done(client))

    assert len(adapter.requests) == 3
    assert errors_of(client, chat['id']) == ['Paused after 3 rounds of function calls. Send "continue" to go on.']


def test_the_same_call_over_and_over_stops_the_turn(client):
    adapter = install(client, [call('workspace_get') for _ in range(9)])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'describe the workspace')
    wait_for(lambda: task_done(client))

    assert len(adapter.requests) == 5
    assert errors_of(client, chat['id']) == ['Stopped: the model asked for the same call 5 times in a row.']


def test_quiet_failing_rounds_stop_the_turn(client):
    adapter = install(client, [call('made_up_tool', n=number) for number in range(6)])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'do the thing')
    wait_for(lambda: task_done(client))

    assert len(adapter.requests) == 4
    assert errors_of(client, chat['id']) == ['Stopped: 4 rounds of function calls in a row failed without the model saying anything. It looks stuck; review the task and send "continue" to resume.']


def test_an_unknown_function_is_answered_with_the_closest_offered_one(client):
    adapter = install(client, [call('note_lst'), final('fixed it')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'list notes')
    wait_for(lambda: task_done(client))

    assert 'not_offered' in adapter.requests[1].messages[-1].text
    assert 'note_list' in adapter.requests[1].messages[-1].text


def test_a_message_sent_while_it_works_redirects_the_turn(client):
    """
    The model reads it on its next round of the same turn, and calls it
    had asked for but not started are skipped.
    """

    gate = asyncio.Event()
    adapter = install(client, [[TextDelta('Looking.'), gate, *call('workspace_get')], final('Stopped, as you asked.')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'describe the workspace')
    wait_for(lambda: adapter.requests)
    send(client, chat['id'], 'wait, only say hello')
    client.portal.call(gate.set)

    done = wait_for(lambda: task_done(client))
    second = adapter.requests[1].messages

    assert done['state'] == 'completed' and len(tasks(client)) == 1 and len(adapter.requests) == 2
    assert [message.role for message in second] == ['user', 'assistant', 'tool', 'user']
    assert second[2].text.startswith('Not run') and second[3].text == 'wait, only say hello'
    assert tool_messages(client, chat['id']) == []
    assert all(row['delivery'] == 'delivered' for row in messages(client, chat['id']))


def test_a_message_sent_during_the_answer_is_answered_in_the_same_turn(client):
    gate = asyncio.Event()
    adapter = install(client, [[TextDelta('First.'), gate, DoneEvent()], final('Second.')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'one')
    wait_for(lambda: adapter.requests)
    send(client, chat['id'], 'two')
    client.portal.call(gate.set)
    wait_for(lambda: task_done(client))

    assert len(tasks(client)) == 1
    assert [(message.role, message.text) for message in adapter.requests[1].messages] == [('user', 'one'), ('assistant', 'First.'), ('user', 'two')]


def test_working_functions_have_short_names_and_keep_their_own_in_phantom(client):
    adapter = install(client, [call('skill', skill_id='plan'), final()])
    provider = create_provider(client)
    set_grants(client, provider['id'], preset='full_access')
    chat = conversation(client, provider)

    assert client.get('/api/v1/team/agents').status_code == 200
    assert client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'bypass_approvals': False}).status_code == 200

    send(client, chat['id'], 'plan it')
    wait_for(lambda: task_done(client))

    offered = {tool.name for tool in adapter.requests[0].tools}

    assert {'edit', 'glob', 'grep', 'question', 'read', 'shell', 'skill', 'subagent', 'webfetch', 'write'} <= offered
    assert not offered & {'skill_get', 'sandbox_run', 'web_fetch', 'agent_call', 'websearch', 'web_search'}
    assert tool_messages(client, chat['id'])[0][1].startswith('skill_get ')


def test_a_question_waits_for_the_users_answer(client):
    adapter = install(client, [call('question', question='Which account?', options=['The first', 'The second']), final('The second it is.')])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'check the account')
    asked = wait_for(lambda: [row for row in messages(client, chat['id']) if row['type'] == 'text' and row['content'] != 'check the account'])

    assert asked[0]['content'] == 'Which account?\n\n1. The first\n2. The second'
    assert len(adapter.requests) == 1 and approvals(client) == []

    send(client, chat['id'], 'the second')
    wait_for(lambda: task_done(client))

    assert len(tasks(client)) == 1
    assert [(row.role, row.text) for row in adapter.requests[1].messages[-2:]] == [('tool', 'The user answered. Their message is next.'), ('user', 'the second')]


def test_a_conversation_left_alone_is_not_asked(client):
    adapter = install(client, [call('question', question='Which account?'), final()])
    provider = create_provider(client)
    chat = conversation(client, provider)

    assert client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'bypass_approvals': True}).status_code == 200

    send(client, chat['id'], 'check the account')
    wait_for(lambda: task_done(client))

    assert 'question' not in {tool.name for tool in adapter.requests[0].tools}
    assert 'Decide yourself' in adapter.requests[1].messages[-1].text
