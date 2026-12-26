"""
The regression gate for pipelines: reopened findings and open findings
at or above a severity fail it, overdue ones when asked; accepted risks,
suspected and closed findings never do; SARIF from a pipeline goes in
through the finding import.
"""

import json

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url
from tests.reports_support import call, finding, target


def gate(client: TestClient, workspace: dict, **params) -> dict:
    response = client.get(f'{workspace_url()}/findings/gate', params=params)

    assert response.status_code == 200, response.text

    return response.json()


def test_a_clean_workspace_passes_and_reopened_findings_fail(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    fixed = finding(client, host['id'], title='XSS', severity='medium')

    assert gate(client, workspace) == {'passed': True, 'reasons': [], 'reopened': [], 'blocking': [], 'exploited': [], 'overdue': 0}

    base = f'{workspace_url()}/findings/{fixed["id"]}'
    call(client, 'PATCH', base, status='resolved')
    call(client, 'PATCH', base, status='reopened')
    result = gate(client, workspace)

    assert result['passed'] is False and result['reasons'] == ['1 finding(s) reopened']
    assert result['reopened'][0]['title'] == 'XSS'


def test_severity_and_overdue_thresholds(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    high = finding(client, host['id'], title='SQLi', severity='high')
    finding(client, host['id'], title='Lead', severity='critical', status='suspected')
    accepted = finding(client, host['id'], title='Legacy TLS', severity='critical')
    call(client, 'POST', f'{workspace_url()}/findings/{accepted["id"]}/risk-acceptance', reason='Isolated host until replacement.', approved_by='CISO', until=(date.today() + timedelta(days=10)).isoformat())

    assert gate(client, workspace, fail_on='critical')['passed'] is True

    high_gate = gate(client, workspace, fail_on='high')

    assert high_gate['passed'] is False and [item['title'] for item in high_gate['blocking']] == ['SQLi']

    call(client, 'PATCH', f'{workspace_url()}/findings/{high["id"]}', remediation_due=(date.today() - timedelta(days=1)).isoformat())

    assert gate(client, workspace)['passed'] is True
    assert gate(client, workspace, fail_on_overdue=True)['reasons'] == ['1 finding(s) past their remediation date']


def test_sarif_from_a_pipeline_is_imported_then_gated(client: TestClient, workspace: dict) -> None:
    target(client, '127.0.0.1')
    sarif = {
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {'name': 'scanner', 'rules': [{'id': 'R1', 'name': 'Injection', 'properties': {'security-severity': '8.5'}}]}},
            'results': [{'ruleId': 'R1', 'level': 'error', 'message': {'text': 'SQL injection in /login'},
                         'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'http://127.0.0.1/login'}}}]}],
        }],
    }

    response = client.post(f'{workspace_url()}/findings/import', json={'format': 'sarif', 'content': json.dumps(sarif), 'dry_run': False})

    assert response.status_code == 200, response.text
    assert gate(client, workspace, fail_on='high')['passed'] is False
