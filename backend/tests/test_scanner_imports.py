"""
Results of other scanners: Nuclei JSON lines and ZAP JSON reports become
findings that keep which tool and template or rule reported them, ZAP's
false positives are left out, and results outside the workspace's scope are
refused, never imported.
"""

import json

from fastapi.testclient import TestClient

from app.core.findings.formats.scanners import from_nuclei, from_zap
from tests.annotations_support import target, workspace_url


NUCLEI = '\n'.join(json.dumps(item) for item in [
    {
        'template-id': 'git-config', 'matcher-name': 'core', 'matched-at': 'http://127.0.0.1/.git/config',
        'info': {'name': 'Git config exposed', 'severity': 'medium', 'classification': {'cwe-id': ['cwe-200']}, 'remediation': 'Block /.git'},
        'extracted-results': ['repositoryformatversion'],
    },
    {
        'template-id': 'open-redirect', 'matched-at': 'https://elsewhere.test/?next=//evil',
        'info': {'name': 'Open redirect', 'severity': 'low'},
    },
])

ZAP = json.dumps({'site': [{
    '@name': 'http://127.0.0.1',
    'alerts': [
        {'pluginid': '40012', 'alert': 'Cross Site Scripting (Reflected)', 'riskcode': '3', 'confidence': '2', 'cweid': '79', 'desc': '<p>Reflected input.</p>', 'solution': '<p>Encode output.</p>',
         'instances': [{'uri': 'http://127.0.0.1/search?q=x', 'method': 'GET', 'param': 'q', 'evidence': '<script>alert(1)</script>'}]},
        {'pluginid': '10020', 'alert': 'Missing anti-clickjacking header', 'riskcode': '2', 'confidence': '0', 'instances': [{'uri': 'http://127.0.0.1/'}]},
    ],
}]})


def test_adapters_keep_attribution() -> None:
    nuclei = from_nuclei(NUCLEI)

    assert nuclei[0]['tool'] == 'nuclei' and nuclei[0]['cwe_id'] == 'CWE-200'
    assert 'template git-config, matcher core' in nuclei[0]['description']

    zap = from_zap(ZAP)

    assert len(zap) == 1
    assert (zap[0]['severity'], zap[0]['affected_parameter'], zap[0]['confidence']) == ('high', 'q', 'firm')
    assert 'Reported by ZAP, rule 40012, GET.' in zap[0]['description']


def test_imports_refuse_results_outside_scope(client: TestClient, workspace: dict) -> None:
    target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings/import'

    preview = client.post(base, json={'format': 'nuclei', 'content': NUCLEI}).json()

    assert (preview['valid'], preview['error_count']) == (1, 1)
    assert 'outside' in preview['errors'][0]['reason']

    created = client.post(base, json={'format': 'zap', 'content': ZAP, 'dry_run': False}).json()

    assert created['created'] == 1

    finding = next(row for row in client.get(f'{workspace_url()}/findings').json() if row['title'].startswith('Cross Site'))

    assert finding['source'] == 'import:zap'
    assert client.post(base, json={'format': 'zap', 'content': '{"nope": 1}'}).status_code == 422
