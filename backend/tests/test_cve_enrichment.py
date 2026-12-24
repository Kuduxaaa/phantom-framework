"""
CVE enrichment: a finding naming a CVE shows NVD's CVSS, EPSS and the
KEV entry, cached per CVE; its own score is untouched; a finding without
a CVE gets nothing; one failing source leaves the others.
"""

import httpx

from fastapi.testclient import TestClient

from app.services import cve_enrichment
from tests.annotations_support import target, workspace_url


CVE = 'CVE-2021-44228'

NVD = {'vulnerabilities': [{'cve': {
    'id': CVE, 'published': '2021-12-10T10:15:09.143', 'vulnStatus': 'Analyzed',
    'descriptions': [{'lang': 'en', 'value': 'Log4Shell'}],
    'metrics': {'cvssMetricV31': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {'baseScore': 10.0, 'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'baseSeverity': 'CRITICAL'}}]},
}}]}

EPSS = {'data': [{'cve': CVE, 'epss': '0.94358', 'percentile': '0.99967', 'date': '2026-11-30'}]}

KEV = {'vulnerabilities': [{'cveID': CVE, 'dateAdded': '2021-12-10', 'dueDate': '2021-12-24', 'knownRansomwareCampaignUse': 'Known', 'vendorProject': 'Apache', 'product': 'Log4j2'}]}


def transport(calls: list, fail_epss: bool = False) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.host)

        if 'nvd' in request.url.host:
            return httpx.Response(200, json=NVD)

        if 'first.org' in request.url.host:
            return httpx.Response(503) if fail_epss else httpx.Response(200, json=EPSS)

        return httpx.Response(200, json=KEV)

    return httpx.MockTransport(answer)


def test_cve_data_is_shown_beside_the_finding(client: TestClient, workspace: dict) -> None:
    cve_enrichment.KEV_CACHE.update({'at': 0.0, 'catalog': None})
    calls: list = []
    client.app.state.container.cve_transport = transport(calls, fail_epss=True)
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'
    finding = client.post(base, json={'title': 'Log4j', 'severity': 'high', 'target_id': host['id'], 'cve_id': CVE, 'cvss_vector': 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'}).json()

    data = client.get(f'{base}/{finding["id"]}/cve').json()

    assert data['nvd']['cvss_v31']['score'] == 10.0
    assert data['kev']['ransomware'] == 'Known'
    assert data['epss'] is None and 'epss' in data['errors']

    again = client.get(f'{base}/{finding["id"]}/cve').json()

    assert again['fetched_at'] == data['fetched_at'] and calls.count('services.nvd.nist.gov') == 1

    client.app.state.container.cve_transport = transport(calls)

    assert client.get(f'{base}/{finding["id"]}/cve', params={'refresh': True}).json()['epss']['percentile'] > 0.99
    assert client.get(f'{base}/{finding["id"]}').json()['cvss_vector'].endswith('A:N')

    other = client.post(base, json={'title': 'No CVE', 'severity': 'low', 'target_id': host['id']}).json()

    assert client.get(f'{base}/{other["id"]}/cve').status_code == 422
