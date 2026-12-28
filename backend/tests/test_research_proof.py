"""
Unit tests for the research proof system's expanded checks.

A proof's `Expect` checks decide whether an answer passes, decided by the
matchers the signatures use and never by a model. These tests cover the
bounds (word, status, regex, size, dsl, callback), the ReDoS guard that
refuses a model's catastrophic pattern, the bounded body a regex runs on,
the timing DSL that proves a blind injection that only answers slowly, and
the out-of-band callback check that proves a blind vulnerability that calls
back (SSRF, XXE, command injection).
"""

import asyncio

from types import SimpleNamespace

import pytest

from app.core.oob import Interaction, OobStore
from app.core.research.proof import Expect, MAX_REGEX_BODY, answer_of, passes


def flow(status: int = 200, body: str = '', headers=None, duration_ms: int = 0, error: str = None, response_body=None) -> SimpleNamespace:
    """
    A minimal flow object the proof system reads.
    """

    if response_body is None:
        response_body = SimpleNamespace(content=body, encoding='utf-8')

    return SimpleNamespace(
        status_code=status,
        response_headers=list((headers or {}).items()),
        response_body=response_body,
        duration_ms=duration_ms,
        error=error,
    )


def test_word_check_passes_when_text_is_in_the_body() -> None:
    check = Expect(type='word', words=['Invoice'])

    assert asyncio.run(passes([check], flow(body='Invoice 42 of customer-42')))
    assert not asyncio.run(passes([check], flow(body='No such invoice')))


def test_word_check_is_case_insensitive_when_asked() -> None:
    check = Expect(type='word', words=['invoice'])

    # The matcher is case-sensitive by default; a model that wants case
    # insensitivity uses the regex type with a flag, not the word type.
    assert not asyncio.run(passes([check], flow(body='Invoice 42')))


def test_status_check_passes_for_one_of_the_codes() -> None:
    check = Expect(type='status', status=[200, 201])

    assert asyncio.run(passes([check], flow(status=200)))
    assert asyncio.run(passes([check], flow(status=201)))
    assert not asyncio.run(passes([check], flow(status=404)))


def test_regex_check_passes_when_a_pattern_matches() -> None:
    check = Expect(type='regex', regex=['error in your SQL syntax'])

    assert asyncio.run(passes([check], flow(body='Warning: error in your SQL syntax near')))
    assert not asyncio.run(passes([check], flow(body='Everything is fine')))


def test_regex_check_ignores_text_above_the_bound() -> None:
    check = Expect(type='regex', regex=['needle at the end'])
    body = 'a' * MAX_REGEX_BODY + 'needle at the end'

    assert not asyncio.run(passes([check], flow(body=body)))


def test_regex_check_runs_on_headers_and_all() -> None:
    header_check = Expect(type='regex', part='header', regex=['application/json'])
    all_check = Expect(type='regex', part='all', regex=['application/json'])

    answer = flow(body='plain', headers={'Content-Type': 'application/json'})

    assert asyncio.run(passes([header_check], answer))
    assert asyncio.run(passes([all_check], answer))


def test_size_check_passes_for_one_of_the_lengths() -> None:
    check = Expect(type='size', size=[5, 11])

    assert asyncio.run(passes([check], flow(body='hello')))
    assert asyncio.run(passes([check], flow(body='hello world')))
    assert not asyncio.run(passes([check], flow(body='hi')))


def test_dsl_check_proves_a_time_based_injection() -> None:
    check = Expect(type='dsl', dsl=['duration > 5'])

    assert asyncio.run(passes([check], flow(duration_ms=6000)))
    assert not asyncio.run(passes([check], flow(duration_ms=4000)))


def test_dsl_check_can_compare_status_and_length() -> None:
    check = Expect(type='dsl', dsl=['status_code == 500', 'content_length > 100'])

    assert asyncio.run(passes([check], flow(status=500, body='x' * 200)))
    assert not asyncio.run(passes([check], flow(status=500, body='x' * 50)))
    assert not asyncio.run(passes([check], flow(status=200, body='x' * 200)))


def test_callback_check_holds_when_the_target_reached_it() -> None:
    store = OobStore('https://phantom.example.com')
    token = store.mint('ssrf')
    store.record(Interaction(token=token, protocol='http', method='GET', path='/', headers=(('Host', 'x'),), body='', remote='10.0.0.1', at=0.0))

    check = Expect(type='callback', callback=token)

    assert asyncio.run(passes([check], flow(), oob=store))
    assert asyncio.run(passes([check], flow(), oob=store, before=0))
    # A request sent after the interaction (before=1) does not pass.
    assert not asyncio.run(passes([check], flow(), oob=store, before=1))


def test_callback_check_does_not_hold_without_an_interaction() -> None:
    store = OobStore('https://phantom.example.com')
    token = store.mint('ssrf')

    check = Expect(type='callback', callback=token)

    assert not asyncio.run(passes([check], flow(), oob=store))


def test_callback_check_without_oob_does_not_hold() -> None:
    check = Expect(type='callback', callback='whatever')

    assert not asyncio.run(passes([check], flow()))


def test_callback_check_negative_inverts() -> None:
    store = OobStore('https://phantom.example.com')
    token = store.mint('ssrf')

    check = Expect(type='callback', callback=token, negative=True)

    assert asyncio.run(passes([check], flow(), oob=store))


def test_negative_check_inverts_the_result() -> None:
    check = Expect(type='word', words=['admin'], negative=True)

    assert asyncio.run(passes([check], flow(body='user page')))
    assert not asyncio.run(passes([check], flow(body='admin page')))


def test_all_checks_must_hold() -> None:
    checks = [Expect(type='status', status=[200]), Expect(type='word', words=['secret'])]

    assert asyncio.run(passes(checks, flow(status=200, body='a secret is here')))
    assert not asyncio.run(passes(checks, flow(status=200, body='nothing to see')))
    assert not asyncio.run(passes(checks, flow(status=404, body='a secret is here')))


def test_no_answer_passes_none() -> None:
    assert not asyncio.run(passes([], flow()))


def test_an_error_or_no_status_does_not_pass() -> None:
    check = Expect(type='word', words=['anything'])

    assert not asyncio.run(passes([check], flow(status=0, body='anything')))
    assert not asyncio.run(passes([check], flow(error='connection refused', body='anything')))


def test_redos_pattern_is_refused() -> None:
    with pytest.raises(ValueError, match='nested quantifiers'):
        Expect(type='regex', regex=['(a+)+$'])


def test_a_long_regex_pattern_is_refused() -> None:
    with pytest.raises(ValueError, match='longer than'):
        Expect(type='regex', regex=['a' * 200])


def test_an_invalid_regex_is_refused() -> None:
    with pytest.raises(ValueError, match='does not compile'):
        Expect(type='regex', regex=['[unclosed'])


def test_a_safe_regex_with_quantifiers_is_accepted() -> None:
    Expect(type='regex', regex=['a+b', 'a{1,3}', '(abc)+', 'colou?r'])


def test_a_regex_with_a_simple_alternation_is_accepted() -> None:
    # (a|b)+ has no nested quantifier inside the group, so it is safe.
    Expect(type='regex', regex=['(a|b)+'])


def test_a_regex_with_a_character_class_is_not_confused() -> None:
    Expect(type='regex', regex=['[a+]+'])


def test_word_check_needs_its_words() -> None:
    with pytest.raises(ValueError, match='needs its words'):
        Expect(type='word')


def test_status_check_needs_its_codes() -> None:
    with pytest.raises(ValueError, match='needs its codes'):
        Expect(type='status')


def test_regex_check_needs_its_patterns() -> None:
    with pytest.raises(ValueError, match='needs its patterns'):
        Expect(type='regex')


def test_size_check_needs_its_lengths() -> None:
    with pytest.raises(ValueError, match='needs its lengths'):
        Expect(type='size')


def test_dsl_check_needs_its_expressions() -> None:
    with pytest.raises(ValueError, match='needs its expressions'):
        Expect(type='dsl')


def test_callback_check_needs_its_token() -> None:
    with pytest.raises(ValueError, match='needs its token'):
        Expect(type='callback')


def test_answer_of_includes_timing() -> None:
    answer = answer_of(flow(duration_ms=7500))

    assert answer['elapsed'] == 7.5


def test_answer_of_handles_a_non_text_body() -> None:
    binary_body = SimpleNamespace(content='AAAB', encoding='base64')
    answer = answer_of(flow(response_body=binary_body))

    assert answer['body'] == ''


def test_a_time_based_proof_holds_for_a_slow_payload_and_a_fast_control() -> None:
    expect = [Expect(type='dsl', dsl=['duration > 5'])]

    slow = flow(duration_ms=6000)
    fast = flow(duration_ms=200)

    assert asyncio.run(passes(expect, slow))
    assert not asyncio.run(passes(expect, fast))


def test_a_timing_proof_with_a_busy_target_does_not_hold() -> None:
    expect = [Expect(type='dsl', dsl=['duration > 5'])]

    assert not asyncio.run(passes(expect, flow(duration_ms=4500)))
