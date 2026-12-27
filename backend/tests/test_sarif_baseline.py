"""
SARIF export carries a stable fingerprint per finding, so a run can be
compared with a baseline: the same weakness keeps the same fingerprint
across scans, `new_since` keeps only what a baseline did not hold, and
`to_sarif` marks each result new or unchanged against one.
"""

from app.core.findings.formats.sarif import FINGERPRINT, baseline_fingerprints, fingerprint, new_since, suppressed, to_sarif


XSS = {'title': 'Reflected input adds markup to the page (XSS)', 'affected_url': 'http://site.test/search?q=1', 'affected_parameter': 'q', 'cwe_id': 'CWE-79'}
SQLI = {'title': 'SQL injection (database error)', 'affected_url': 'http://site.test/item?id=2', 'affected_parameter': 'id', 'cwe_id': 'CWE-89'}


def test_the_fingerprint_is_stable_across_runs_and_ignores_query_values() -> None:
    again = dict(XSS, affected_url='http://site.test/search?q=9999')

    assert fingerprint(XSS) == fingerprint(again)
    assert fingerprint(XSS) != fingerprint(SQLI)


def test_every_result_carries_its_fingerprint() -> None:
    document = to_sarif([XSS, SQLI], '1.0')
    results = document['runs'][0]['results']

    assert all(FINGERPRINT in result['partialFingerprints'] for result in results)
    assert baseline_fingerprints(document) == {fingerprint(XSS), fingerprint(SQLI)}


def test_new_since_keeps_only_what_the_baseline_did_not_hold() -> None:
    baseline = baseline_fingerprints(to_sarif([XSS], '1.0'))
    fresh = new_since([XSS, SQLI], baseline)

    assert [record['cwe_id'] for record in fresh] == ['CWE-89']


def test_to_sarif_marks_results_against_a_baseline() -> None:
    baseline = baseline_fingerprints(to_sarif([XSS], '1.0'))
    results = {result['properties']['cwe_id']: result for result in to_sarif([XSS, SQLI], '1.0', baseline=baseline)['runs'][0]['results']}

    assert results['CWE-79']['baselineState'] == 'unchanged'
    assert results['CWE-89']['baselineState'] == 'new'


def test_without_a_baseline_no_state_is_set() -> None:
    result = to_sarif([XSS], '1.0')['runs'][0]['results'][0]

    assert 'baselineState' not in result


def test_a_rule_carries_a_security_severity_for_ci_readers() -> None:
    rated = dict(SQLI, severity='high', cvss_score=8.6)
    worded = dict(XSS, severity='critical')
    rules = {rule['id']: rule for rule in to_sarif([rated, worded], '1.0')['runs'][0]['tool']['driver']['rules']}

    assert rules['SQL-injection-database-error']['properties']['security-severity'] == '8.6'
    assert rules['Reflected-input-adds-markup-to-the-page-XSS']['properties']['security-severity'] == '9.8'


def test_the_level_follows_the_severity_whatever_its_case() -> None:
    results = to_sarif([dict(SQLI, severity='Critical'), dict(XSS, severity='MEDIUM')], '1.0')['runs'][0]['results']
    by_cwe = {result['properties']['cwe_id']: result['level'] for result in results}

    assert by_cwe['CWE-89'] == 'error'
    assert by_cwe['CWE-79'] == 'warning'


def test_a_suppression_with_no_usable_status_still_suppresses() -> None:
    assert suppressed({'suppressions': [{}]}) is True
    assert suppressed({'suppressions': [{'status': None}]}) is True
    assert suppressed({'suppressions': [{'status': 'accepted'}]}) is True
    assert suppressed({'suppressions': [{'status': 'rejected'}]}) is False
    assert suppressed({'suppressions': []}) is False
    assert suppressed({}) is False
