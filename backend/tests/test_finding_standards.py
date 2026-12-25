"""
Standards from a finding's CWE: the OWASP Top 10:2021 category and the
related PCI DSS v4.0 6.2.4 attack type, in the API and in report exports,
as cross-references only.
"""

from fastapi.testclient import TestClient

from app.core.findings.standards import OWASP_2021, standards_of
from tests.reports_support import complete_pentest, engagement, finding, report_url


def test_known_weaknesses_map_to_their_category() -> None:
    assert [(item.framework, item.id) for item in standards_of('CWE-79')] == [('OWASP Top 10:2021', 'A03:2021'), ('PCI DSS v4.0', '6.2.4')]
    assert standards_of('918')[0].title == 'Server-Side Request Forgery'
    assert standards_of('CWE-639')[0].id == 'A01:2021'
    assert [item.id for item in standards_of('CWE-1104')] == ['A06:2021']
    assert standards_of('CWE-99999') == [] and standards_of(None) == [] and standards_of('not a cwe') == []


def test_a_known_cwe_lends_its_fix_when_none_was_written(client: TestClient, workspace: dict) -> None:
    data = engagement(client, workspace)

    lent = finding(client, data['target']['id'], title='Manual SQLi', cwe_id='CWE-89')
    kept = finding(client, data['target']['id'], title='Own fix', cwe_id='CWE-89', remediation='Rewrite the query by hand.')
    none = finding(client, data['target']['id'], title='No CWE')

    assert lent['remediation'] and 'parameteri' in lent['remediation'].lower()
    assert kept['remediation'] == 'Rewrite the query by hand.'
    assert not none['remediation']


def test_every_weakness_belongs_to_one_category_only() -> None:
    seen = {}

    for category in OWASP_2021:
        for cwe in category.cwes:
            assert cwe not in seen, f'CWE-{cwe} is in {seen.get(cwe)} and {category.id}'
            seen[cwe] = category.id


def test_findings_and_reports_carry_the_references(client: TestClient, workspace: dict) -> None:
    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    plain = finding(client, data['target']['id'], title='No CWE yet')

    assert [item['id'] for item in client.get(f'/api/v1/findings/{data["high"]["id"]}').json()['standards']] == ['A03:2021', '6.2.4']
    assert plain['standards'] == []

    markdown = client.get(f'{report_url(report["id"])}/export').text

    assert '[OWASP Top 10:2021 A03:2021](https://owasp.org/Top10/A03_2021-Injection/): Injection' in markdown
    assert 'PCI DSS v4.0 6.2.4' in markdown and 'Related: Injection attacks' in markdown
