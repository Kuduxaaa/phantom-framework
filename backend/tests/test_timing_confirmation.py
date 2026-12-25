"""
Time-based findings are confirmed with a control request: the delay must
follow the payload, so a page that is merely slow is not reported.
"""

import asyncio
import types

import pytest

from app.core.scanners.timing import control_url, is_timing_signature, reproduced, timing_candidate
from app.engines import signature as signature_module
from app.engines.signature import SignatureEngine


def test_a_signature_is_timing_when_a_matcher_reads_the_duration() -> None:
    assert is_timing_signature({'requests': [{'matchers': [{'type': 'dsl', 'dsl': ['duration > 5']}]}]})
    assert is_timing_signature({'matchers': [{'type': 'dsl', 'dsl': ['duration >= 4']}]})
    assert not is_timing_signature({'matchers': [{'type': 'regex', 'regex': ['error']}]})
    assert not is_timing_signature({'requests': [{'matchers': [{'type': 'word', 'words': ['x']}]}]})


def test_a_control_url_replaces_the_payload_with_a_harmless_value() -> None:
    assert control_url('http://h/p?id=sleep(5)', 'sleep(5)') == 'http://h/p?id=1'
    assert control_url('http://h/p?id=a%20b', 'a b') == 'http://h/p?id=1'
    assert control_url('http://h/p?id=x', 'in-a-header') is None
    assert control_url('http://h/p?id=x', None) is None


def test_the_delay_counts_only_when_it_follows_the_payload() -> None:
    assert reproduced(6.0, 0.4)
    assert not reproduced(6.0, 5.9)
    assert not reproduced(3.0, 0.1)


class FakeClient:
    """
    A client whose answer is slow for URLs that still carry the delaying
    payload and quick otherwise, timed by a fake monotonic clock so no
    test waits for a real delay.
    """

    def __init__(self, slow_for: str, fail: bool = False) -> None:
        self.slow_for = slow_for
        self.fail = fail
        self.now = 0.0
        self.sent = []

    async def request(self, method: str, url: str) -> dict:
        self.sent.append(url)

        if self.fail:
            return {'error': 'no answer'}

        self.now += 6.0 if self.slow_for in url else 0.1

        return {'status_code': 200}


def confirm(match, slow_for, monkeypatch, fail=False):
    client = FakeClient(slow_for, fail=fail)
    monkeypatch.setattr(signature_module.time, 'monotonic', lambda: client.now)
    context = types.SimpleNamespace(http=client)
    keep, info = asyncio.run(SignatureEngine()._confirm_timing(context, match))

    return keep, info, client


def test_only_a_slow_match_is_a_timing_candidate() -> None:
    quick = [{'url': 'http://h/p?id=x', 'elapsed': 0.2}]
    slow = {'url': 'http://h/p?id=sleep(5)', 'elapsed': 6.1}

    assert timing_candidate(quick) is None
    assert timing_candidate([]) is None
    assert timing_candidate([slow]) is slow
    assert timing_candidate([quick[0], slow]) is slow


def test_an_error_match_in_a_timing_signature_is_not_second_guessed() -> None:
    error_place = [{'url': 'http://h/p?id=%27', 'payload': "'", 'elapsed': 0.3}]

    assert timing_candidate(error_place) is None


def test_a_real_injection_is_kept_and_made_firm(monkeypatch: pytest.MonkeyPatch) -> None:
    match = {'method': 'GET', 'url': 'http://h/p?id=sleep(5)', 'payload': 'sleep(5)'}
    keep, info, client = confirm(match, 'sleep(5)', monkeypatch)

    assert keep
    assert info['reproduced'] and info['with_payload'] >= 4 and info['control'] < 1
    assert 'http://h/p?id=1' in client.sent


def test_a_page_that_is_simply_slow_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    match = {'method': 'GET', 'url': 'http://h/p?id=sleep(5)', 'payload': 'sleep(5)'}
    keep, info, _ = confirm(match, 'http://h/p', monkeypatch)

    assert not keep and not info['reproduced']


def test_a_payload_that_leaves_no_control_is_kept_unconfirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    match = {'method': 'GET', 'url': 'http://h/p?id=x', 'payload': 'went-to-a-header'}
    keep, info, client = confirm(match, 'never', monkeypatch)

    assert keep and info is None and client.sent == []


def test_a_non_get_place_is_kept_unconfirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    match = {'method': 'POST', 'url': 'http://h/p', 'payload': 'sleep(5)'}
    keep, info, client = confirm(match, 'sleep(5)', monkeypatch)

    assert keep and info is None and client.sent == []


def test_a_request_that_does_not_answer_leaves_the_finding_as_it_is(monkeypatch: pytest.MonkeyPatch) -> None:
    match = {'method': 'GET', 'url': 'http://h/p?id=sleep(5)', 'payload': 'sleep(5)'}
    keep, info, _ = confirm(match, 'sleep(5)', monkeypatch, fail=True)

    assert keep and info is None
