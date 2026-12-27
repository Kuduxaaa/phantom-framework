"""
Software versions seen on a target compared with NVD's records: ranges
are read here, unversioned and foreign records are left out, and a failed
lookup records nothing.
"""

import httpx
import pytest

from fastapi.testclient import TestClient

from app.core.findings.technologies import PRODUCTS, exact, known_in, names, order, rating
from app.services import version_check
from tests.annotations_support import target


def record(cve: str, *matches: dict, **extra) -> dict:
    return {'cve': {
        'id': cve, 'vulnStatus': 'Analyzed', 'descriptions': [{'lang': 'en', 'value': f'About {cve}'}],
        'metrics': {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseScore': extra.pop('score', 7.5), 'baseSeverity': 'HIGH'}}]},
        'configurations': [{'nodes': [{'cpeMatch': list(matches)}], **({'operator': 'AND'} if extra.pop('both', False) else {})}], **extra,
    }}


def match(product: str = 'php:php', version: str = '*', software: str = '*', **bounds) -> dict:
    return {'vulnerable': True, 'criteria': f'cpe:2.3:a:{product}:{version}:*:*:*:*:{software}:*:*', **bounds}


RECORDS = [
    record('CVE-2020-0001', match(versionStartIncluding='8.2.0', versionEndExcluding='8.2.5')),
    record('CVE-2020-0002', match(versionEndExcluding='8.2.1')),
    record('CVE-2020-0003', match(version='8.2.1'), score=9.1, both=True),
    record('CVE-2020-0004', match()),
    record('CVE-2020-0005', match(version='-')),
    record('CVE-2020-0006', match(product='other:php', versionEndIncluding='9.0.0')),
    record('CVE-2020-0007', match(software='wordpress', versionEndIncluding='9.0.0')),
    record('CVE-2020-0008', match(versionEndIncluding='9.0.0'), vulnStatus='Rejected'),
    record('CVE-2020-0009', match(versionEndIncluding='9.0.0'), cveTags=[{'tags': ['disputed']}]),
]


def test_only_records_that_name_the_version_count() -> None:
    found = known_in(RECORDS, PRODUCTS['php'], '8.2.1')

    assert [(item.cve_id, item.partly) for item in found] == [('CVE-2020-0003', True), ('CVE-2020-0001', False)]
    assert known_in(RECORDS, PRODUCTS['php'], '8.2.5') == []


def test_a_negated_node_does_not_name_the_version() -> None:
    node = {'negate': True, 'cpeMatch': [match(versionEndExcluding='9.0.0')]}
    negated = {'cve': {'id': 'CVE-NEG', 'vulnStatus': 'Analyzed', 'descriptions': [], 'metrics': {}, 'configurations': [{'nodes': [node]}]}}

    assert known_in([negated], PRODUCTS['php'], '8.2.1') == []
    assert len(known_in([record('CVE-POS', match(versionEndExcluding='9.0.0'))], PRODUCTS['php'], '8.2.1')) == 1


def test_the_newest_cvss_version_sets_the_rating() -> None:
    both = {
        'cvssMetricV40': [{'type': 'Primary', 'cvssData': {'baseScore': 9.3, 'baseSeverity': 'CRITICAL'}}],
        'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseScore': 7.5, 'baseSeverity': 'HIGH'}}],
    }

    assert rating(both) == ('critical', 9.3)
    assert rating({'cvssMetricV2': [{'cvssData': {'baseScore': 5.0}, 'baseSeverity': 'MEDIUM'}]}) == ('medium', 5.0)


def test_an_open_ended_range_still_names_the_version() -> None:
    criteria = 'cpe:2.3:a:php:php:*:*:*:*:*:*:*:*'
    start_only = {'vulnerable': True, 'criteria': criteria, 'versionStartIncluding': '8.0.0'}
    nameless = {'vulnerable': True, 'criteria': criteria}

    assert names(start_only, PRODUCTS['php'], '9.9.9') is True
    assert names(start_only, PRODUCTS['php'], '7.0.0') is False
    assert names(nameless, PRODUCTS['php'], '9.9.9') is False


def test_versions_are_compared_as_numbers() -> None:
    assert [exact(text) for text in ('5.5.9-1ubuntu4', 'v1.18.0', '3.13', '10', None)] == ['5.5.9', '1.18.0', None, None, None]
    assert order('3.0.0-rc1') < order('3.0.0') == order('3.0') < order('3.0.9') < order('3.0.10')
    assert order('2.0-dev') < order('2.0-alpha') < order('2.0-beta') < order('2.0-rc1') < order('2.0-rc2') < order('2.0')
    assert order('2.0-alpha2') < order('2.0-beta1')
    assert order('1.2.3-SNAPSHOT') < order('1.2.3')
    assert order('1.2.3.RELEASE') == order('1.2.3.Final') == order('1.2.3+build') == order('1.2.3')
    assert order('9.4.44.v20210927') == order('9.4.44')


@pytest.fixture
def nvd(monkeypatch: pytest.MonkeyPatch) -> dict:
    state = {'status': 200, 'asked': []}

    def answer(request: httpx.Request) -> httpx.Response:
        state['asked'].append(request.url.params['virtualMatchString'])

        return httpx.Response(state['status'], json={'totalResults': len(RECORDS), 'vulnerabilities': RECORDS})

    monkeypatch.setattr(version_check, 'nvd_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))
    monkeypatch.setattr(version_check, 'RECORDS', {})

    return state


def test_a_target_is_checked(client: TestClient, workspace: dict, nvd: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    host = target(client, '127.0.0.1')['id']
    send = lambda dry=False: client.post('/api/v1/findings/versions', params={'target_id': host, 'dry_run': dry})

    assert send().json()['notes'] == ['No software version has been seen on this target yet']

    async def seen(_session, identifier: str) -> list:
        assert identifier == '127.0.0.1'

        return [('php', 'PHP', '8.2.1', 'x-powered-by'), ('python', 'Python', '3.13', 'server'), ('shop', 'Shop', '1.0.0', 'server')]

    monkeypatch.setattr(version_check, 'versions_on', seen)
    nvd['status'] = 429

    assert send().status_code == 409 and client.get('/api/v1/findings').json() == []

    nvd['status'] = 200

    assert send(True).json()['valid'] == 1
    assert send().json()['created'] == 1

    again = send().json()

    assert (again['created'], again['existing']) == (0, 1)
    assert again['notes'] == ['Checked PHP 8.2.1', 'Not checked, the full version is not shown: Python 3.13', 'Not checked, unknown to NVD here: Shop 1.0.0']
    assert nvd['asked'] == ['cpe:2.3:a:php:php'] * 2

    found, = client.get('/api/v1/findings').json()

    assert (found['title'], found['status'], found['severity'], found['confidence'], found['target_id']) == ('Known vulnerabilities in PHP 8.2.1', 'suspected', 'high', 'tentative', host)
    assert 'CVE-2020-0001' in found['description'] and 'CVE-2020-0002' not in found['description']
    assert '8.2.1' not in str(nvd['asked'])
