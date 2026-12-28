"""
Comparing two runs. These tests feed the comparator two scorecards in their JSON
form — no live run — and check it reports the right deltas: the headline score,
which weakness classes improved or regressed, which were newly covered or
dropped, and which detectors moved their share of the traffic.
"""

from app.bench.compare import compare, render_comparison_markdown


BASELINE = {
    'score': 80.0, 'recall': 0.8, 'precision': 1.0,
    'detected': 8, 'planted': 10, 'false_positives': 0, 'requests': 1000,
    'by_cwe': [
        {'cwe': 'CWE-79', 'detected': 1, 'planted': 1},
        {'cwe': 'CWE-89', 'detected': 1, 'planted': 1},
        {'cwe': 'CWE-22', 'detected': 0, 'planted': 1},
        {'cwe': 'CWE-611', 'detected': 1, 'planted': 1},
    ],
    'by_engine': [
        {'engine': 'crawler', 'requests': 600},
        {'engine': 'signature', 'requests': 400},
    ],
}

CURRENT = {
    'score': 90.0, 'recall': 0.9, 'precision': 1.0,
    'detected': 9, 'planted': 10, 'false_positives': 0, 'requests': 1200,
    'by_cwe': [
        {'cwe': 'CWE-79', 'detected': 0, 'planted': 1},   # regressed
        {'cwe': 'CWE-89', 'detected': 1, 'planted': 1},   # unchanged
        {'cwe': 'CWE-22', 'detected': 1, 'planted': 1},   # improved
        {'cwe': 'CWE-94', 'detected': 1, 'planted': 1},   # new class
        # CWE-611 is gone -> removed
    ],
    'by_engine': [
        {'engine': 'crawler', 'requests': 700},
        {'engine': 'signature', 'requests': 450},
    ],
}


def test_headline_deltas():
    comp = compare(BASELINE, CURRENT)

    assert comp.score == (80.0, 90.0)
    assert comp.score_delta == 10.0
    assert comp.requests == (1000, 1200)
    assert comp.requests_delta == 200
    assert comp.detected == (8, 9)


def test_classifies_each_weakness_class():
    status = {item.cwe: item.status for item in compare(BASELINE, CURRENT).by_cwe}

    assert status['CWE-79'] == 'regressed'
    assert status['CWE-89'] == 'unchanged'
    assert status['CWE-22'] == 'improved'
    assert status['CWE-94'] == 'new'
    assert status['CWE-611'] == 'removed'


def test_regressions_and_improvements_are_separated():
    comp = compare(BASELINE, CURRENT)

    assert {item.cwe for item in comp.regressions} == {'CWE-79', 'CWE-611'}
    assert {item.cwe for item in comp.improvements} == {'CWE-22', 'CWE-94'}


def test_detector_cost_deltas():
    deltas = {item.engine: item.delta for item in compare(BASELINE, CURRENT).by_engine}

    assert deltas['crawler'] == 100
    assert deltas['signature'] == 50


def test_render_lists_the_changes():
    out = render_comparison_markdown(compare(BASELINE, CURRENT))

    assert 'Regressions' in out and 'CWE-79' in out and 'CWE-611' in out
    assert 'Improvements' in out and 'CWE-22' in out and 'CWE-94' in out
    assert 'Cost change by detector' in out
    assert '80.0 → 90.0' in out


def test_identical_runs_report_no_change():
    out = render_comparison_markdown(compare(BASELINE, BASELINE))

    assert 'No change' in out
    assert compare(BASELINE, BASELINE).score_delta == 0.0
