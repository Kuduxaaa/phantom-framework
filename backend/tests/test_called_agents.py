"""
The user's agents called from a conversation: with `@` by the user, by the
model itself, never with more rights than the caller, approvals in the
calling conversation, stopping both together, and the agents' settings.
"""

import asyncio
import json

from typing import Any, Dict, List

import pytest

from fastapi.testclient import TestClient

from app.agents.providers.types import DoneEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from app.core.team.mentions import mentioned
from tests.provider_support import BRIDGE, ScriptedAdapter, approvals, create_provider, install, set_grants, workspace_of, wait_for


NAMES = ('Researcher', 'Verifier')


def say(text: str) -> List[Any]:
    return [TextDelta(text), UsageEvent(10, 5), DoneEvent()]


def call(name: str, **arguments: Any) -> List[Any]:
    return [ToolCallEvent(ToolCall(f'call-{name}', name, arguments)), UsageEvent(10, 5), DoneEvent()]


class Chat(ScriptedAdapter):
    """
    A model that is either the conversation's or one of the agents.
    """

    def __init__(self, scripts: Dict[str, List[List[Any]]]):
        super().__init__([])

        self.scripts = {name: list(rounds) for name, rounds in scripts.items()}
        self.seen: Dict[str, List[Any]] = {}

    async def events(self, request: Any):
        name = next((name for name in NAMES if f'You are "{name}"' in request.system), 'main')
        self.seen.setdefault(name, []).append(request)
        rounds = self.scripts.get(name, [])

        for item in rounds.pop(0) if rounds else say(f'{name} done'):
            if isinstance(item, asyncio.Event):
                await item.wait()
            else:
                yield item


def talk(client: TestClient, scripts: Dict[str, List[List[Any]]], text: str, grants: Any = None) -> tuple:
    install(client, [])
    chat = Chat(scripts)
    client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: chat
    workspace_of(client, 'Shop')
    provider = create_provider(client)

    if grants is not None:
        set_grants(client, provider['id'], grants=grants)

    assert client.get('/api/v1/team/agents').status_code == 200

    made = client.post(f'{BRIDGE}/conversations', json={'agent_id': provider['agent_id'], 'title': 'Chat', 'confirm_sharing': True}).json()
    sent = client.post(f'{BRIDGE}/conversations/{made["id"]}/messages', json={'content': text, 'type': 'text'}, headers={'Idempotency-Key': 'one'})

    assert sent.status_code in (200, 201), sent.text

    return chat, made['id']


def rows(client: TestClient, conversation_id: int) -> List[dict]:
    return client.get(f'{BRIDGE}/conversations/{conversation_id}/messages?limit=100').json()['items']


def answered(client: TestClient, conversation_id: int, text: str) -> List[dict]:
    def look() -> Any:
        found = rows(client, conversation_id)

        return found if any(row['type'] == 'text' and row['content'] == text and not row['streaming'] for row in found) else None

    return wait_for(look, timeout=25)


def child_of(found: List[dict]) -> int:
    shown = next(row['content'] for row in found if row['type'] == 'tool_call' and row['content'].startswith('agent_call '))

    return json.loads(shown.split(' ', 1)[1])['conversation_id']


@pytest.mark.parametrize('text, expected', [
    ('@Researcher look, then @verifier', ['Researcher', 'Verifier']),
    ('mail ana@Researcher.test or bob@market.test', []),
    ('@Researchers and @Researcher.test', []),
    ('(@Researcher), again @Researcher.', ['Researcher']),
    ('@API Tester go', ['API Tester']),
])
def test_only_names_that_start_a_word_call(text: str, expected: List[str]) -> None:
    assert mentioned(text, ['Researcher', 'Verifier', 'API', 'API Tester']) == expected


def test_the_user_calls_an_agent_with_at(client: TestClient) -> None:
    chat, talk_id = talk(client, {'Researcher': [say('Order 2 is open to anyone')], 'main': [say('It is broken')]}, '@Researcher is order 2 safe?')
    child = child_of(answered(client, talk_id, 'It is broken'))

    assert 'is order 2 safe?' in chat.seen['Researcher'][0].messages[0].text
    assert any(message.role == 'tool' and 'Order 2 is open to anyone' in message.text for message in chat.seen['main'][0].messages)
    assert 'agent_call' in {spec.name for spec in chat.seen['main'][0].tools} and 'agent_call' not in {spec.name for spec in chat.seen['Researcher'][0].tools}
    assert all(f'- {name} (' in chat.seen['main'][0].system for name in NAMES)

    listed = client.get(f'{BRIDGE}/conversations').json()['items']

    assert child not in [item['id'] for item in listed] and client.get(f'{BRIDGE}/conversations/{child}').json()['parent_id'] == talk_id


def test_the_model_calls_an_agent_itself_and_may_not_invent_one(client: TestClient) -> None:
    chat, talk_id = talk(
        client, {'main': [call('agent_call', agent='Nobody', task='x'), call('agent_call', agent='Verifier', task='Check order 2'), say('Checked')], 'Verifier': [say('Refuted')]}, 'Is order 2 safe?',
    )
    answered(client, talk_id, 'Checked')

    assert 'is called Nobody' in chat.seen['main'][1].messages[-1].text and 'Refuted' in chat.seen['main'][2].messages[-1].text
    assert chat.seen['Verifier'][0].messages[0].text == 'Your task:\nCheck order 2'


def test_a_called_agent_has_no_more_rights_than_its_caller(client: TestClient) -> None:
    chat, talk_id = talk(client, {'main': [say('Done')]}, '@Researcher test it', {'http_evidence': ['read']})
    answered(client, talk_id, 'Done')
    offered = {spec.name for spec in chat.seen['Researcher'][0].tools}

    assert 'flow_list' in offered and not offered & {'repeater_send', 'flow_replay', 'finding_create'}


def test_approvals_of_a_called_agent_wait_in_the_conversation(client: TestClient) -> None:
    grants = {'http_evidence': ['read'], 'testing': ['read', 'create', 'update', 'execute'], 'workspace': ['read', 'create', 'update']}
    _chat, talk_id = talk(client, {'Researcher': [call('flow_replay', flow_id=1), say('Could not send')], 'main': [say('Not sent')]}, '@Researcher replay it', grants)

    def waiting() -> Any:
        return [row for row in approvals(client) if row['state'] == 'pending'] or None

    approval = wait_for(waiting, timeout=25)[0]

    assert approval['conversation_id'] == talk_id
    assert client.post(f'{BRIDGE}/approvals/{approval["id"]}', json={'decision': 'deny'}).status_code == 200

    child = child_of(answered(client, talk_id, 'Not sent'))

    assert any('denied' in row['content'] for row in rows(client, child) if row['type'] == 'tool_result')


def test_stopping_the_conversation_stops_the_agent(client: TestClient) -> None:
    _chat, talk_id = talk(client, {'Researcher': [[asyncio.Event()]]}, '@Researcher take your time')
    turns = client.app.state.container.providers.state.turns
    wait_for(lambda: len(turns) == 2 and all(handle.task_id for handle in turns.values()) or None, timeout=25)

    assert client.post(f'{BRIDGE}/tasks/{turns[talk_id].task_id}/cancel', json={}).status_code == 200

    wait_for(lambda: not turns or None, timeout=25)


def test_agents_can_be_made_changed_and_removed(client: TestClient) -> None:
    base = '/api/v1/team/agents'
    starters = client.get(base).json()

    assert [item['name'] for item in starters] == ['Researcher', 'Verifier']
    assert client.post(base, json={'name': 'researcher'}).status_code == 422 and client.post(base, json={'name': 'Ana', 'duty': 'reporter'}).status_code == 422

    changed = client.patch(f'{base}/{starters[0]["id"]}', json={'name': 'Mira', 'icon': 'bug', 'access': 'read'}).json()

    assert (changed['name'], changed['icon'], changed['access']) == ('Mira', 'bug', 'read')
    assert client.delete(f'{base}/{starters[1]["id"]}').status_code == 204
    assert sorted(item['name'] for item in client.post(f'{base}/restore').json()) == ['Researcher', 'Verifier']
