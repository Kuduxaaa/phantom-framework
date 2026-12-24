"""
Finding import and export: JSON, CSV and SARIF exports carry the
documented mapping under the export redaction policy, a CSV export
imports back as existing rows, foreign SARIF imports with severity, URL
and CWE mapped, rows without a known target are refused per row, a dry
run saves nothing.
"""

import json

from fastapi.testclient import TestClient

from app.core.findings.formats import from_csv, normal_cwe
from tests.annotations_support import target, workspace_url
from tests.notes_support import run_sql


SECRET = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl'

SARIF = {
    'version': '2.1.0',
    'runs': [{
        'tool': {'driver': {'name': 'OtherScanner', 'rules': [{'id': 'sqli', 'shortDescription': {'text': 'SQL injection'}, 'properties': {'tags': ['security', 'external/cwe/cwe-89']}}]}},
        'results': [
            {'ruleId': 'sqli', 'level': 'error', 'message': {'text': 'SQL injection in id'}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'http://127.0.0.1/item?id=1'}}}], 'properties': {'security-severity': '9.8'}},
            {'ruleId': 'sqli', 'level': 'warning', 'message': {'text': 'Elsewhere'}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'http://unknown.test/'}}}]},
        ],
    }],
}


def test_exports_map_fields_and_mask_secrets(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'

    client.post(base, json={'target_id': host['id'], 'title': '=HYPERLINK("x")', 'severity': 'high', 'cwe_id': 'CWE-79', 'affected_url': 'http://127.0.0.1/q?x=1', 'poc': SECRET})

    exported = client.get(f'{base}/export', params={'format': 'csv'})

    assert exported.status_code == 200
    assert exported.headers['x-phantom-redacted'] == 'true' and exported.headers['x-phantom-entries'] == '1'
    assert "'=HYPERLINK" in exported.text and 'eyJhbGciOiJIUzI1NiJ9' not in exported.text
    assert from_csv(exported.text)[0]['title'] == '=HYPERLINK("x")'

    sarif = client.get(f'{base}/export', params={'format': 'sarif'}).json()
    result = sarif['runs'][0]['results'][0]

    assert sarif['version'] == '2.1.0' and result['level'] == 'error'
    assert result['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'http://127.0.0.1/q?x=1'
    assert result['properties']['cwe_id'] == 'CWE-79'
    assert sarif['runs'][0]['tool']['driver']['rules'][0]['properties']['tags'] == ['external/cwe/cwe-79']

    document = client.get(f'{base}/export', params={'format': 'json', 'severity': 'low'}).json()

    assert document['count'] == 0 and document['redacted'] is True

    again = client.post(f'{base}/import', json={'format': 'csv', 'content': exported.text, 'dry_run': False}).json()

    assert (again['valid'], again['existing'], again['created']) == (1, 1, 0)


def test_a_scanner_finding_is_recognised_in_its_own_export(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'
    signature = run_sql(client, 'SELECT id FROM signatures LIMIT 1')[0][0]
    made = client.post(base, json={'target_id': host['id'], 'title': 'Reflected XSS', 'affected_url': 'http://127.0.0.1/q'}).json()
    run_sql(client, 'UPDATE findings SET signature_id = :signature WHERE id = :id', signature=signature, id=made['id'])

    again = client.post(f'{base}/import', json={'format': 'json', 'content': client.get(f'{base}/export', params={'format': 'json'}).text, 'dry_run': False}).json()

    assert (again['existing'], again['created']) == (1, 0)


def test_sarif_import_previews_then_creates(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'
    body = {'format': 'sarif', 'content': json.dumps(SARIF)}

    preview = client.post(f'{base}/import', json=body).json()

    assert (preview['rows'], preview['valid'], preview['created'], preview['error_count'], preview['dry_run']) == (2, 1, 0, 1, True)
    assert preview['errors'][0]['row'] == 2 and 'No target' in preview['errors'][0]['reason']
    assert client.get(base).json() == []

    done = client.post(f'{base}/import', json={**body, 'dry_run': False, 'target_id': host['id']}).json()

    assert (done['created'], done['error_count']) == (2, 0)

    rows = {row['title']: row for row in client.get(base).json()}

    assert (rows['SQL injection in id']['severity'], rows['SQL injection in id']['cwe_id']) == ('critical', 'CWE-89')
    assert rows['Elsewhere']['severity'] == 'medium'
    assert client.post(f'{base}/import', json={'format': 'json', 'content': '{"nope": 1}'}).status_code in (400, 422)
    assert client.post(f'{base}/import', json={**body, 'target_id': 999999}).status_code in (400, 422)


def test_cwe_spellings_normalise() -> None:
    assert [normal_cwe(value) for value in ('79', 'cwe-79', 'CWE79', 'CWE-79', 'other')] == ['CWE-79', 'CWE-79', 'CWE-79', 'CWE-79', 'other']
