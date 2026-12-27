"""
The benchmark end to end: the real native scan pipeline is run against every
target and its hardened twin, and the scorecard is held to its bar. This is the
reproducible measure itself — no model, no network, no database — and it guards
against regressions in two directions at once: a detector that stops finding a
planted weakness drops recall, and a detector that fires on the hardened twin
drops precision.
"""

import pytest

from app.bench.scoring import Scorecard
from app.bench.suite import run_suite


@pytest.fixture(scope='module')
def card() -> Scorecard:
    return run_suite()


def test_no_false_positives_on_the_hardened_twins(card: Scorecard):
    offenders = [(target.name, fp.cwe, fp.path) for target in card.targets for fp in target.false_positives]

    assert card.false_positives == 0, f'false positives on hardened targets: {offenders}'
    assert card.precision == 1.0


def test_every_planted_weakness_is_detected(card: Scorecard):
    missed = [(target.name, outcome.cwe, outcome.title) for target in card.targets for outcome in target.outcomes if not outcome.detected]

    assert missed == [], f'planted weaknesses not detected: {missed}'
    assert card.recall == 1.0


def test_the_headline_score_is_perfect_on_this_suite(card: Scorecard):
    assert card.score == 100.0


def test_every_cwe_class_is_fully_detected(card: Scorecard):
    assert all(item.detected == item.planted for item in card.by_cwe)


def test_the_run_is_bounded_in_traffic(card: Scorecard):
    # A bound, not a target: a sudden jump means a detector started fuzzing far
    # more than before and is worth a look.
    assert card.requests < 20_000
    assert card.planted == 12
