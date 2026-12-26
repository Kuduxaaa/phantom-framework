"""
A lock file imported as findings: each affected package once with its
advisories, clean and withdrawn ones left out, and a failed lookup is an
error instead of a clean result.
"""

import json

import httpx
import pytest

from fastapi.testclient import TestClient

from app.core.findings.formats.lockfiles import packages_of
from app.services import dependency_check
from tests.annotations_support import target


def advisory(name: str, severity: str = 'HIGH', **extra) -> dict:
    return {
        'id': name, 'summary': f'About {name}', 'database_specific': {'severity': severity},
        'affected': [{'package': {'ecosystem': 'npm', 'name': 'lodash'}, 'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '4.17.12'}]}]}], **extra,
    }


ADVISORIES = {item['id']: item for item in (
    advisory('GHSA-1', 'CRITICAL', aliases=['CVE-2019-10744']),
    advisory('OTHER-1', aliases=['CVE-2019-10744']),
    advisory('GHSA-2', 'MODERATE'),
    advisory('GHSA-3', withdrawn='2024-01-01T00:00:00Z'),
)}

LOCK = json.dumps({'lockfileVersion': 3, 'packages': {
    '': {'name': 'app', 'version': '1.0.0'},
    'node_modules/lodash': {'version': '4.17.11', 'resolved': 'https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz'},
    'node_modules/a/node_modules/@scope/ok': {'version': '2.0.0'},
    'node_modules/old': {'version': '1.0.0'},
    'node_modules/mine': {'version': '1.0.0', 'resolved': 'git+ssh://git@example.com/mine.git'},
}})


@pytest.fixture
def osv(monkeypatch: pytest.MonkeyPatch) -> dict:
    state = {'status': 200, 'asked': []}

    def answer(request: httpx.Request) -> httpx.Response:
        if state['status'] != 200:
            return httpx.Response(state['status'])

        if not request.url.path.endswith('/querybatch'):
            return httpx.Response(200, json=ADVISORIES[request.url.path.rpartition('/')[2]])

        queries = json.loads(request.content)['queries']
        state['asked'].append([item['package']['name'] for item in queries])
        pages = {('lodash', None): {'vulns': [{'id': 'GHSA-1'}, {'id': 'OTHER-1'}], 'next_page_token': 'two'}, ('lodash', 'two'): {'vulns': [{'id': 'GHSA-2'}]}, ('old', None): {'vulns': [{'id': 'GHSA-3'}]}}

        return httpx.Response(200, json={'results': [pages.get((item['package']['name'], item.get('page_token')), {}) for item in queries]})

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))

    return state


def test_an_affected_package_is_one_finding(client: TestClient, workspace: dict, osv: dict) -> None:
    body = {'format': 'dependencies', 'content': LOCK, 'target_id': target(client, '127.0.0.1')['id'], 'dry_run': False}

    assert client.post('/api/v1/findings/import', json=body).json()['created'] == 1
    assert client.post('/api/v1/findings/import', json=body).json()['existing'] == 1
    assert osv['asked'][:2] == [['@scope/ok', 'lodash', 'old'], ['lodash']]

    found = client.get('/api/v1/findings').json()[0]

    assert (found['title'], found['severity'], found['confidence'], found['cve_id'], found['affected_url']) == ('Vulnerable dependency: lodash 4.17.11', 'critical', 'tentative', 'CVE-2019-10744', 'pkg:npm/lodash@4.17.11')
    assert found['description'].count('Fixed in 4.17.12') == 2


def test_a_failed_lookup_is_not_a_clean_result(client: TestClient, workspace: dict, osv: dict) -> None:
    body = {'format': 'dependencies', 'content': LOCK, 'target_id': target(client, '127.0.0.1')['id']}
    osv['status'] = 503

    assert client.post('/api/v1/findings/import', json=body).status_code == 409
    assert client.post('/api/v1/findings/import', json={**body, 'content': 'flask>=2'}).status_code == 422


@pytest.mark.parametrize('text, expected', [
    ('Flask[async]==2.0.1 ; python_version > "3"\nrequests>=2\n-e .\nurllib3==1.26.4 \\\n    --hash=sha256:aa', ['pkg:pypi/Flask@2.0.1', 'pkg:pypi/urllib3@1.26.4']),
    ('[[package]]\nname = "flask"\nversion = "2.0.1"\n\n[[package]]\nname = "own"\nversion = "1"\nsource = {type = "git", url = "x"}\n\n[metadata]\nlock-version = "2.0"\n', ['pkg:pypi/flask@2.0.1']),
    ('version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "flask"\nversion = "2.0.1"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "app"\nversion = "0"\nsource = { virtual = "." }\n', ['pkg:pypi/flask@2.0.1']),
    ('version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "time"\nversion = "0.1.40"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', ['pkg:cargo/time@0.1.40']),
    ('{"packages": [{"name": "a/b", "version": "v1.2.0"}, {"name": "a/dev", "version": "dev-main"}], "packages-dev": []}', ['pkg:composer/a/b@1.2.0']),
    ('{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}', ['pkg:npm/a@1.0.0', 'pkg:npm/b@2.0.0']),
])
def test_lock_files_are_told_apart(text: str, expected: list) -> None:
    assert [package.purl for package in packages_of(text)] == expected
