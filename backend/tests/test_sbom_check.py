"""
A bill of materials imported as findings, the same way a lock file is
(`test_dependency_check.py`): each affected package once with its
advisories, and a failed lookup is an error instead of a clean result.
"""

import json

from fastapi.testclient import TestClient

from tests.annotations_support import target
from tests.test_dependency_check import LOCK, osv  # noqa: F401  (reused OSV mock)


BOM = json.dumps({
    'bomFormat': 'CycloneDX', 'specVersion': '1.5',
    'components': [
        {'type': 'library', 'name': 'lodash', 'version': '4.17.11', 'purl': 'pkg:npm/lodash@4.17.11'},
        {'type': 'library', 'name': '@scope/ok', 'version': '2.0.0', 'purl': 'pkg:npm/%40scope/ok@2.0.0'},
        {'type': 'library', 'name': 'old', 'version': '1.0.0', 'purl': 'pkg:npm/old@1.0.0'},
        {'type': 'library', 'name': 'no-purl', 'version': '1.0.0'},
    ],
})


def test_an_affected_package_from_a_bom_is_one_finding(client: TestClient, workspace: dict, osv: dict) -> None:
    body = {'format': 'sbom', 'content': BOM, 'target_id': target(client, '127.0.0.1')['id'], 'dry_run': False}

    assert client.post('/api/v1/findings/import', json=body).json()['created'] == 1
    assert osv['asked'][:2] == [['@scope/ok', 'lodash', 'old'], ['lodash']]

    found = client.get('/api/v1/findings').json()[0]

    assert (found['title'], found['severity'], found['confidence'], found['affected_url']) == ('Vulnerable dependency: lodash 4.17.11', 'critical', 'tentative', 'pkg:npm/lodash@4.17.11')


def test_a_failed_lookup_is_not_a_clean_result(client: TestClient, workspace: dict, osv: dict) -> None:
    body = {'format': 'sbom', 'content': BOM, 'target_id': target(client, '127.0.0.1')['id']}
    osv['status'] = 503

    assert client.post('/api/v1/findings/import', json=body).status_code == 409


def test_not_a_bill_of_materials_is_refused(client: TestClient, workspace: dict, osv: dict) -> None:
    body = {'format': 'sbom', 'content': LOCK, 'target_id': target(client, '127.0.0.1')['id']}

    assert client.post('/api/v1/findings/import', json=body).status_code == 422
