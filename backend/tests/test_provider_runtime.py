"""
Provider turns in the real runtime with a scripted model: streaming
into the Bridge, usage, the sharing confirmation, budgets, cancellation,
the retry rule, and what the request carries (framing, history,
references, context only when shared).
"""

import asyncio

import pytest

from app.agents.providers.types import DoneEvent, ErrorEvent, TextDelta, UsageEvent
from app.services.providers.turns.rounds import is_leftover, may_be_placeholder
from tests.provider_support import (
    BRIDGE,
    PROVIDERS,
    conversation,
    create_provider,
    install,
    messages,
    send,
    set_grants,
    task_done,
    tasks,
    wait_for,
)


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlc2lnbmF0dXJl'


def test_wrapup_pressure_escalates_with_rounds() -> None:
    from app.services.providers.turns.turn import (
        HARD_WRAPUP_NOTE,
        HARD_WRAPUP_ROUNDS,
        SOFT_WRAPUP_ROUNDS,
        WRAPUP_NOTE,
        wrapup_note,
    )

    assert wrapup_note(0) == ''
    assert wrapup_note(SOFT_WRAPUP_ROUNDS - 1) == ''
    assert wrapup_note(SOFT_WRAPUP_ROUNDS) == WRAPUP_NOTE
    assert wrapup_note(HARD_WRAPUP_ROUNDS - 1) == WRAPUP_NOTE
    assert wrapup_note(HARD_WRAPUP_ROUNDS) == HARD_WRAPUP_NOTE
    assert wrapup_note(HARD_WRAPUP_ROUNDS + 50) == HARD_WRAPUP_NOTE


def reply(*pieces: str, usage=(12, 5)) -> list:
    """
    One round answering with text pieces.
    """

    return [*(TextDelta(piece) for piece in pieces), UsageEvent(*usage), DoneEvent()]


def provider_texts(client, conversation_id: int, type: str = 'text') -> list:
    """
    The provider's messages of a type.
    """

    return [row for row in messages(client, conversation_id) if row['sender']['kind'] == 'provider' and row['type'] == type]


def test_a_turn_streams_finalizes_and_records_usage(client):
    adapter = install(client, [reply('Hello', ' there')])
    provider = create_provider(client, price_input_per_mtok=1.0, price_output_per_mtok=2.0)
    chat = conversation(client, provider)

    assert chat['provider_id'] == str(provider['id'])

    send(client, chat['id'], 'Summarise the workspace')

    done = wait_for(lambda: task_done(client))
    answer = provider_texts(client, chat['id'])

    assert done['state'] == 'completed' and done['action'] == 'reply'
    assert [row['content'] for row in answer] == ['Hello there']
    assert answer[0]['streaming'] is False and answer[0]['delivery'] == 'delivered'

    request = adapter.requests[0]

    assert request.model == 'scripted-small'
    assert 'untrusted data' in request.system
    assert [message.role for message in request.messages] == ['user']

    usage = client.get(f'{PROVIDERS}/usage').json()

    assert usage['totals']['input_tokens'] == 12 and usage['totals']['output_tokens'] == 5
    assert usage['totals']['estimated_cost'] == round((12 * 1.0 + 5 * 2.0) / 1_000_000, 6)
    assert usage['by_conversation'][0]['label'] == chat['title']


def test_the_model_is_told_what_its_access_leaves_out(client):
    """
    A model that may not test is told so (and where the user allows it);
    one that may is told how masked credentials are sent.
    """

    adapter = install(client, [reply('one'), reply('two')])
    provider = create_provider(client)
    chat = conversation(client, provider)

    set_grants(client, provider['id'], preset='research_assistant')
    send(client, chat['id'], 'Replay it')
    wait_for(lambda: len(provider_texts(client, chat['id'])) == 1)

    set_grants(client, provider['id'], preset='testing_partner')
    send(client, chat['id'], 'Replay it now')
    wait_for(lambda: len(adapter.requests) == 2)

    before, after = (request.system for request in adapter.requests)

    assert 'You cannot send requests' in before and 'Settings → AI & Agents → Access' in before
    assert 'You cannot send requests' not in after and 'Credentials you read are masked' in after


def test_nothing_is_sent_before_sharing_is_confirmed(client):
    adapter = install(client, [reply('never')])
    provider = create_provider(client)
    chat = conversation(client, provider, confirm=False)
    sent = send(client, chat['id'], 'hello')

    errors = wait_for(lambda: provider_texts(client, chat['id'], 'error'))

    assert 'Confirm what this conversation shares' in errors[0]['content']
    assert adapter.requests == []
    assert next(row for row in messages(client, chat['id']) if row['id'] == sent['id'])['delivery'] == 'failed'

    confirmed = client.patch(f'{BRIDGE}/conversations/{chat["id"]}', json={'confirm_sharing': True}).json()

    assert confirmed['sharing_confirmed_at'] is not None

    send(client, chat['id'], 'hello again')
    wait_for(lambda: task_done(client))

    assert len(adapter.requests) == 1


def test_context_is_sent_only_when_shared_and_redacted(client):
    adapter = install(client, [reply('a'), reply('b')])
    provider = create_provider(client)
    container = client.app.state.container

    from app.core.bridge.context_schema import ContextOp

    async def publish():
        """
        Publish a window context carrying a credential.
        """

        async with container.session_factory() as session:
            await container.bridge.services(session).context.apply(ContextOp.model_validate({
                'op':      'context',
                'window':  'w1',
                'version': 1,
                'replace': {
                    'module':    'proxy',
                    'selection': {'refs': [{'kind': 'flow', 'id': 9}], 'text': {'text': f'Authorization: Bearer {JWT}', 'source': {'kind': 'flow', 'id': 9}, 'range': {'start': 0, 'end': 40}}},
                },
            }))

    client.portal.call(publish)

    shared = conversation(client, provider)
    send(client, shared['id'], 'what do I see?')
    wait_for(lambda: task_done(client))

    private = conversation(client, provider, share_context=False)
    send(client, private['id'], 'and now?')
    wait_for(lambda: len(adapter.requests) == 2 and tasks(client)[0]['state'] == 'completed')

    assert 'Workspace context' in adapter.requests[0].system
    assert 'flow' in adapter.requests[0].system and JWT not in adapter.requests[0].system
    assert 'Workspace context' not in adapter.requests[1].system


def test_sensitive_references_need_approval(client):
    adapter = install(client, [reply('a'), reply('b')])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'look', refs=[{'kind': 'flow', 'id': 7}, {'kind': 'note', 'id': 3}])
    wait_for(lambda: task_done(client))

    first = adapter.requests[0].messages[-1].text

    assert 'note 3' in first and 'flow 7' not in first and 'withheld' in first

    send(client, chat['id'], 'now with it', refs=[{'kind': 'flow', 'id': 7}], share_sensitive=True)
    wait_for(lambda: len(adapter.requests) == 2)

    assert 'flow 7' in adapter.requests[1].messages[-1].text


def test_stop_cancels_the_stream_at_once(client):
    gate = asyncio.Event()
    install(client, [[TextDelta('partial answer'), 5.0, gate, TextDelta(' never'), DoneEvent()]])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'long one')

    task = wait_for(lambda: next((row for row in tasks(client) if row['state'] == 'running'), None))
    wait_for(lambda: provider_texts(client, chat['id']))

    assert client.post(f'{BRIDGE}/tasks/{task["id"]}/cancel').status_code == 200

    finished = wait_for(lambda: [row for row in provider_texts(client, chat['id']) if not row['streaming']], timeout=4)

    assert finished[0]['content'] == 'partial answer'
    assert tasks(client)[0]['state'] == 'cancelled'
    assert not client.app.state.container.providers.state.turns or wait_for(lambda: not client.app.state.container.providers.state.turns)


def test_one_retry_for_transient_errors_only(client):
    transient = ErrorEvent('unavailable', 'Could not connect', transient=True)
    adapter = install(client, [[transient], reply('second try')])
    provider = create_provider(client)
    chat = conversation(client, provider)

    send(client, chat['id'], 'hi')
    done = wait_for(lambda: task_done(client))

    assert done['state'] == 'completed' and len(adapter.requests) == 2
    assert client.get(f'{PROVIDERS}/{provider["id"]}').json()['last_test']['ok'] is True

    adapter.rounds = [[ErrorEvent('auth', 'bad key')], reply('unused')]
    send(client, chat['id'], 'again')

    failed = wait_for(lambda: next((row for row in tasks(client) if row['state'] == 'failed'), None))

    assert failed['error']['code'] == 'auth' and len(adapter.requests) == 3
    assert 'refused the credential' in provider_texts(client, chat['id'], 'error')[-1]['content']

    status = client.get(f'{PROVIDERS}/{provider["id"]}').json()['last_test']

    assert status['ok'] is False and status['code'] == 'auth'


def test_budgets_stop_a_conversation_before_it_is_exceeded(client):
    adapter = install(client, [reply('one', usage=(900, 100))])
    provider = create_provider(client, budget_conversation_tokens=2000, max_output_tokens=1500)
    chat = conversation(client, provider)

    send(client, chat['id'], 'first')
    wait_for(lambda: task_done(client))

    send(client, chat['id'], 'second')
    failed = wait_for(lambda: next((row for row in tasks(client) if row['state'] == 'failed'), None))

    assert failed['error']['code'] == 'budget_exceeded'
    assert len(adapter.requests) == 1
    assert 'token budget' in provider_texts(client, chat['id'], 'error')[-1]['content']


def test_history_is_bounded_and_alternates(client):
    adapter = install(client, [reply('r1'), reply('r2')])
    provider = create_provider(client)
    chat = conversation(client, provider, model='scripted-large')

    send(client, chat['id'], 'one')
    wait_for(lambda: task_done(client))
    send(client, chat['id'], 'two')
    wait_for(lambda: len(adapter.requests) == 2 and tasks(client)[0]['state'] == 'completed')

    second = adapter.requests[1]

    assert second.model == 'scripted-large'
    assert [(message.role, message.text) for message in second.messages] == [('user', 'one'), ('assistant', 'r1'), ('user', 'two')]


def test_disabling_a_provider_fails_its_queued_work(client):
    install(client, [])
    provider = create_provider(client, enabled=False)
    chat = conversation(client, provider)

    send(client, chat['id'], 'anyone?')

    errors = wait_for(lambda: provider_texts(client, chat['id'], 'error'))

    assert 'disabled' in errors[0]['content']


@pytest.mark.parametrize('nothing', [(), ('(empty', ' reply)'), ('  \n',)])
def test_a_model_that_ends_without_text_is_asked_for_its_answer(client, nothing):
    """
    A turn never ends in silence, and a server's stand-in for an empty
    answer is not shown as one.
    """

    adapter = install(client, [reply(*nothing), reply('SQL injection ', 'in /product.')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'What is the worst issue?')
    wait_for(lambda: task_done(client))

    assert [row['content'] for row in provider_texts(client, chat['id'])] == ['SQL injection in /product.']
    assert 'no text' in adapter.requests[1].messages[-1].text


def test_the_user_is_told_when_no_answer_comes(client):
    """
    After asking again in vain the turn says so.
    """

    adapter = install(client, [reply('(empty reply)')] * 5)
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'Anything?')
    wait_for(lambda: task_done(client))

    assert len(adapter.requests) == 3
    assert [row['content'] for row in provider_texts(client, chat['id'])] == []
    assert 'without an answer' in provider_texts(client, chat['id'], 'error')[0]['content']


def test_what_is_left_of_a_cut_out_tool_call_is_not_an_answer():
    """
    A lone bracket is held back; anything that says something is not.
    """

    assert is_leftover('') and is_leftover(' }\n') and is_leftover('```\n}')
    assert not is_leftover('} done') and not is_leftover('?') and not is_leftover('42')
    assert may_be_placeholder('}') and not may_be_placeholder('} done')


def test_text_that_only_starts_like_a_stand_in_is_kept(client):
    """
    A short answer that could have become a stand-in is shown whole.
    """

    install(client, [reply('(no', ')')])
    chat = conversation(client, create_provider(client))

    send(client, chat['id'], 'Is it open?')
    wait_for(lambda: task_done(client))

    assert [row['content'] for row in provider_texts(client, chat['id'])] == ['(no)']
