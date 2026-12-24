"""
The turn keeps a conversation inside the model's context window: large
tool results are shortened for the model, and the oldest tool-calling
rounds are dropped before the window overflows, never orphaning a result
from the call it answers.
"""

from app.agents.providers.types import ChatMessage
from app.services.providers.turns.turn import (
    MAX_TOOL_RESULT_CHARS,
    MIN_CONTEXT_CHARS,
    clamp_result,
    context_budget,
    fit_context,
)


def test_a_small_tool_result_is_left_alone() -> None:
    assert clamp_result('small') == 'small'


def test_a_large_tool_result_is_shortened_with_a_marker() -> None:
    clamped = clamp_result('x' * 50_000)

    assert len(clamped) < MAX_TOOL_RESULT_CHARS + 200
    assert 'more characters not shown to the model' in clamped


def test_the_budget_grows_with_the_window_and_has_a_floor() -> None:
    assert context_budget(240_000, 2048) > context_budget(32_000, 2048)
    assert context_budget(None, 2048) == MIN_CONTEXT_CHARS
    assert context_budget(1, 2048) == MIN_CONTEXT_CHARS


def rounds(n: int) -> list:
    out = []

    for i in range(n):
        out.append(ChatMessage('assistant', '', (object(),)))
        out.append(ChatMessage('tool', 'R' * 10_000, tool_call_id=f'c{i}', name='read'))

    return out


def test_a_generous_window_keeps_every_round() -> None:
    prefix = [ChatMessage('user', 'hello')]
    messages = prefix + rounds(3)

    kept = fit_context(messages, base=1, budget=1_000_000)

    assert len(kept) == len(messages)
    assert kept[0].role == 'user'


def test_a_tight_window_drops_the_oldest_rounds_but_keeps_pairs() -> None:
    prefix = [ChatMessage('user', 'hello')]
    messages = prefix + rounds(6)

    kept = fit_context(messages, base=1, budget=MIN_CONTEXT_CHARS)

    assert kept[0].role == 'user'
    assert len(kept) < len(messages)

    for i, message in enumerate(kept):
        if message.role == 'tool':
            assert kept[i - 1].role == 'assistant'


def test_the_last_round_is_never_dropped_even_when_over_budget() -> None:
    prefix = [ChatMessage('user', 'hello')]
    messages = prefix + rounds(4)

    kept = fit_context(messages, base=1, budget=1)

    assert kept[0].role == 'user'
    assert kept[-1].role == 'tool'
    assert kept[-2].role == 'assistant'


def test_what_the_user_said_during_the_turn_is_never_dropped() -> None:
    big = 'x' * 1000
    turn = [
        ChatMessage('user', 'go'),
        ChatMessage('assistant', big),
        ChatMessage('user', 'only the orders API'),
        ChatMessage('assistant', big),
        ChatMessage('assistant', 'last'),
    ]

    assert [message.text for message in fit_context(turn, base=1, budget=100)] == ['go', 'only the orders API', 'last']
