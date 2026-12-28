"""
The benchmark's scoring, tested on its own with synthetic findings so the
logic is proven apart from any live run: how a finding is credited to a
planted weakness, how two weaknesses of one CWE are told apart by address,
how a hardened-twin finding counts as a false positive while an unplanted
finding on the vulnerable target does not, and how the suite aggregates.
"""

from types import SimpleNamespace

from app.bench.scoring import build_scorecard, normalize_cwe, score_target
from app.bench.targets import BenchTarget, PlantedVuln


def finding(cwe, url=None):
    return SimpleNamespace(cwe_id=cwe, affected_url=url)


def target(*vulns):
    return BenchTarget(name='t', title='T', description='d', vulns=tuple(vulns))


def test_normalize_cwe_reads_every_spelling():
    assert normalize_cwe('CWE-79') == 'CWE-79'
    assert normalize_cwe('cwe-79') == 'CWE-79'
    assert normalize_cwe('79') == 'CWE-79'
    assert normalize_cwe('CWE-1336') == 'CWE-1336'
    assert normalize_cwe(None) is None
    assert normalize_cwe('') is None
    assert normalize_cwe('no-number') is None


def test_a_matching_cwe_counts_as_detected():
    sql = target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/product', 'id'))
    score = score_target(sql, [finding('CWE-89', 'http://x/product?id=1')], [])

    assert score.detected == 1
    assert score.planted == 1
    assert score.outcomes[0].detected is True


def test_a_missing_class_counts_as_a_miss():
    both = target(
        PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/product', 'id'),
        PlantedVuln('CWE-79', 'xss', 'medium', 'XSS', '/search', 'q'),
    )
    score = score_target(both, [finding('CWE-89', 'http://x/product')], [])

    assert score.detected == 1
    assert {outcome.cwe: outcome.detected for outcome in score.outcomes} == {'CWE-89': True, 'CWE-79': False}


def test_two_weaknesses_of_one_cwe_are_told_apart_by_address():
    exposure = target(
        PlantedVuln('CWE-538', 'exposure', 'medium', '.env', '/.env'),
        PlantedVuln('CWE-538', 'exposure', 'medium', '.git', '/.git/config'),
    )

    # Only /.env is found: the other weakness of the same CWE stays a miss.
    one = score_target(exposure, [finding('CWE-538', 'http://x/.env')], [])

    assert one.detected == 1
    assert {outcome.path: outcome.detected for outcome in one.outcomes} == {'/.env': True, '/.git/config': False}

    both = score_target(exposure, [finding('CWE-538', 'http://x/.env'), finding('CWE-538', 'http://x/.git/config')], [])

    assert both.detected == 2


def test_an_unplanted_finding_on_the_vulnerable_target_is_unexpected_not_a_false_positive():
    sql = target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/product', 'id'))
    score = score_target(sql, [finding('CWE-89', 'http://x/product'), finding('CWE-209', 'http://x/product')], [])

    assert score.unexpected == ('CWE-209',)
    assert len(score.false_positives) == 0


def test_a_finding_against_the_hardened_twin_is_a_false_positive():
    sql = target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/product', 'id'))
    score = score_target(sql, [finding('CWE-89', 'http://x/product')], [finding('CWE-79', 'http://x/search')])

    assert len(score.false_positives) == 1
    assert score.false_positives[0].cwe == 'CWE-79'


def test_the_scorecard_aggregates_recall_precision_and_score():
    perfect = score_target(target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/p', 'id')), [finding('CWE-89', 'http://x/p')], [])
    card = build_scorecard([perfect])

    assert card.recall == 1.0
    assert card.precision == 1.0
    assert card.f1 == 1.0
    assert card.score == 100.0


def test_a_false_positive_lowers_precision_and_the_score():
    hit = target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/p', 'id'))
    score = score_target(hit, [finding('CWE-89', 'http://x/p')], [finding('CWE-79', 'http://x/s')])
    card = build_scorecard([score])

    assert card.detected == 1
    assert card.false_positives == 1
    assert card.precision == 0.5
    assert card.recall == 1.0
    assert card.score < 100.0


def test_a_miss_lowers_recall():
    miss = target(
        PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/p', 'id'),
        PlantedVuln('CWE-79', 'xss', 'medium', 'XSS', '/s', 'q'),
    )
    card = build_scorecard([score_target(miss, [finding('CWE-89', 'http://x/p')], [])])

    assert card.recall == 0.5
    assert card.precision == 1.0


def test_by_cwe_counts_detection_per_class():
    first = score_target(target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/p', 'id')), [finding('CWE-89', 'http://x/p')], [])
    second = score_target(target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi2', '/q', 'id')), [], [])
    card = build_scorecard([first, second])

    by_cwe = {item.cwe: (item.detected, item.planted) for item in card.by_cwe}

    assert by_cwe['CWE-89'] == (1, 2)


def test_to_json_is_complete_and_serialisable():
    import json

    score = score_target(target(PlantedVuln('CWE-89', 'sqli', 'high', 'SQLi', '/p', 'id')), [finding('CWE-89', 'http://x/p')], [], requests=10, seconds=1.5)
    card = build_scorecard([score], generated_at='2026-12-27T00:00:00+00:00')
    data = card.to_json()

    assert data['score'] == 100.0
    assert data['planted'] == 1 and data['detected'] == 1
    assert data['generated_at'] == '2026-12-27T00:00:00+00:00'
    assert data['targets'][0]['name'] == 't'
    assert json.loads(json.dumps(data))['by_cwe'][0]['cwe'] == 'CWE-89'
