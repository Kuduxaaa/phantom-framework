"""
The matcher engine decides whether a response satisfies a signature. These
cover the edges where a matcher used to fire on a response it should not,
or crash the whole batch on a malformed clause.
"""

from app.core.signatures.matchers import MatcherEngine
from app.core.signatures.dsl import DSLEngine


def response(body: str = 'hello', status: int = 200) -> dict:
    return {'body': body, 'headers': {}, 'status_code': status}


def test_a_dsl_comparison_against_an_unknown_name_does_not_fire() -> None:
    engine = DSLEngine()
    assert engine.evaluate_condition('missingvar != "safe"', response()) is False
    assert engine.evaluate_condition('typo == typo', response()) is False


def test_an_unknown_name_does_not_satisfy_an_or_matcher() -> None:
    engine = DSLEngine()
    matcher = {'type': 'dsl', 'dsl': ['status_code == 999', 'missingvar != "x"'], 'condition': 'or'}
    assert MatcherEngine.match(matcher, response(), engine) is False


def test_known_fields_and_variables_still_compare() -> None:
    engine = DSLEngine()
    assert engine.evaluate_condition('status_code == 200', response()) is True
    assert engine.evaluate_condition('content_length > 1', response()) is True
    assert engine.evaluate_condition('body contains "ell"', response()) is True
    engine.variables = {'token': 'abc'}
    assert engine.evaluate_condition('token == abc', response()) is True


def test_a_malformed_binary_pattern_fails_closed() -> None:
    assert MatcherEngine.match({'type': 'binary', 'binary': ['xyz']}, response()) is False
    assert MatcherEngine.match({'type': 'binary', 'binary': ['abc']}, response()) is False
    assert MatcherEngine.match({'type': 'binary', 'binary': ['68656c6c6f']}, response()) is True


def test_a_scalar_status_matches_without_crashing() -> None:
    assert MatcherEngine.match({'type': 'status', 'status': 200}, response()) is True
    assert MatcherEngine.match({'type': 'status', 'status': 404}, response()) is False
    assert MatcherEngine.match({'type': 'status', 'status': [200]}, response()) is True


def test_a_scalar_size_matches_without_crashing() -> None:
    # `size: 1234` written as a bare int (not a list) must not abort the
    # signature batch; it is read like a one-element list, as status is.
    assert MatcherEngine.match({'type': 'size', 'size': 5}, response('hello')) is True
    assert MatcherEngine.match({'type': 'size', 'size': 9}, response('hello')) is False
    assert MatcherEngine.match({'type': 'size', 'size': [5]}, response('hello')) is True


def test_a_regex_dot_does_not_cross_newlines() -> None:
    body = '<title>A</title>\n<p>junk</p>\n<title>B</title>'
    matcher = {'type': 'regex', 'regex': [r'<title>(.*)</title>']}
    assert MatcherEngine.match(matcher, response(body)) is True
    spanning = {'type': 'regex', 'regex': [r'junk.*junk']}
    assert MatcherEngine.match(spanning, response(body)) is False
    anchored = {'type': 'regex', 'regex': [r'^<p>']}
    assert MatcherEngine.match(anchored, response(body)) is True
