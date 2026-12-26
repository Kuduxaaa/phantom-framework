"""
The local CVE library: an update keeps both feeds, search and a finding's
CVE data work offline, and a broken feed leaves the copy as it was.
"""

import gzip

import httpx

from fastapi.testclient import TestClient

from app.services import cve_enrichment
from tests.annotations_support import target


API = '/api/v1'

CVE = 'CVE-2021-44228'

KEV = {'dateReleased': '2026-12-01T10:00:00Z', 'vulnerabilities': [
    {'cveID': CVE, 'dateAdded': '2021-12-10', 'dueDate': '2021-12-24', 'knownRansomwareCampaignUse': 'Known', 'vendorProject': 'Apache', 'product': 'Log4j2', 'vulnerabilityName': 'Apache Log4j2 Remote Code Execution'},
    {'cveID': 'CVE-2024-0001', 'dateAdded': '2024-01-01', 'vendorProject': 'Example', 'product': 'Router', 'vulnerabilityName': 'Example Router Bypass'},
]}

EPSS = f'#model_version:v2026,score_date:2026-12-02T00:00:00Z\ncve,epss,percentile\n{CVE},0.94358,0.99967\nCVE-2020-1111,0.01,0.5\n'


def feeds(epss: bytes) -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(200, json=KEV) if 'cisa' in request.url.host else httpx.Response(200, content=epss))


def test_the_library_updates_searches_and_answers_offline(client: TestClient, workspace: dict) -> None:
    container = client.app.state.container
    cve_enrichment.KEV_CACHE.update({'at': 0.0, 'catalog': None})

    assert client.get(f'{API}/cves/library').json()['updated_at'] is None
    assert client.get(f'{API}/cves').json() == []
    assert client.get(f'{API}/findings/gate', params={'fail_on_exploited': True}).status_code == 409

    container.cve_transport = feeds(gzip.compress(EPSS.encode()))
    state = client.post(f'{API}/cves/library').json()

    assert (state['exploited'], state['scored'], state['kev_date'], state['epss_date']) == (2, 2, '2026-12-01', '2026-12-02')

    container.cve_transport = feeds(b'not gzip')

    assert client.post(f'{API}/cves/library').status_code == 409
    assert client.get(f'{API}/cves/library').json() == state

    found = lambda text: [row['cve_id'] for row in client.get(f'{API}/cves', params={'q': text}).json()]

    assert found('') == ['CVE-2024-0001', CVE]
    assert found('apache LOG4J2') == [CVE] and found('apache router') == [] and found('100%') == []
    assert client.get(f'{API}/cves', params={'q': 'cve-2020-1111'}).json()[0] | {'epss': 0.01, 'exploited': False} == client.get(f'{API}/cves', params={'q': 'CVE-2020-1111'}).json()[0]

    container.cve_transport = httpx.MockTransport(lambda request: httpx.Response(503))
    finding = client.post(f'{API}/findings', json={'title': 'Log4j', 'target_id': target(client, '127.0.0.1')['id'], 'cve_id': CVE}).json()
    data = client.get(f'{API}/findings/{finding["id"]}/cve').json()

    assert data['kev']['ransomware'] == 'Known' and data['epss'] == {'score': 0.94358, 'percentile': 0.99967, 'date': '2026-12-02'}
    assert list(data['errors']) == ['nvd']

    package = {'title': 'Old router', 'target_id': finding['target_id'], 'affected_url': 'pkg:npm/router@1.0.0', 'description': 'CVE-2020-1111 and CVE-2024-0001'}
    other = client.post(f'{API}/findings', json=package).json()
    client.post(f'{API}/findings', json={**package, 'title': 'Only mentions it', 'affected_url': 'http://127.0.0.1/'})
    gate = client.get(f'{API}/findings/gate', params={'fail_on_exploited': True}).json()

    assert not gate['passed'] and [item['id'] for item in gate['exploited']] == [finding['id'], other['id']]
    assert client.get(f'{API}/findings/gate').json()['passed']
