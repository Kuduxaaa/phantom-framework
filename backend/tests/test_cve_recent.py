"""
New CVEs: an update reads the last 30 days from NVD page by page and tells
it nothing but dates, those of a technology in the inventory come first,
and when NVD fails the last good reading stays with its date.
"""

import gzip
import json

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from fastapi.testclient import TestClient

from app.services import cve_recent
from tests.agent_support import issue_token
from tests.annotations_support import workspace_url
from tests.test_agent_permissions import call
from tests.test_cve_library import EPSS, KEV
from tests.test_version_check import match, record


API = '/api/v1/cves'


def published(cve: str, days: float, *matches: dict, **extra) -> dict:
    moment = datetime.now(timezone.utc) - timedelta(days=days)

    return record(cve, *matches, published=moment.strftime('%Y-%m-%dT%H:%M:%S.000'), **extra)


def named(product: str, status: str) -> list:
    return [{'source': 'cna@example.test', 'affectedData': [{'vendor': 'Someone', 'product': product, 'versions': [{'version': '1.0.0', 'status': status}]}]}]


def records() -> list:
    unrated = published('CVE-2026-0003', 1)
    unrated['cve'].update(metrics={}, configurations=[])

    return [
        published('CVE-2026-0001', 20, match(product='f5:nginx'), score=9.8),
        published('CVE-2026-0002', 3, configurations=[], affected=named('Plugin for nginx', 'affected') + named('nginx', 'unaffected')),
        unrated,
        published('CVE-2026-0004', 2, match(product='f5:nginx'), vulnStatus='Rejected'),
        published('CVE-2024-0001', 10, match(product='f5:nginx', software='wordpress')),
        published('CVE-2026-0005', 15, configurations=[], affected=named('NGINX Open Source', 'affected')),
    ]


def sources(asked: list, answer) -> httpx.MockTransport:
    def serve(request: httpx.Request) -> httpx.Response:
        if 'cisa' in request.url.host:
            return httpx.Response(200, json=KEV)

        if 'nvd' not in request.url.host:
            return httpx.Response(200, content=gzip.compress(EPSS.encode()))

        asked.append(request)

        return answer(request)

    return httpx.MockTransport(serve)


@pytest.fixture
def pauses(monkeypatch: pytest.MonkeyPatch) -> list:
    waited: list = []

    async def pause(seconds: float) -> None:
        waited.append(seconds)

    monkeypatch.setattr(cve_recent, 'PAGE', 2)
    monkeypatch.setattr(cve_recent, 'wait', pause)

    return waited


def test_new_cves_are_counted_and_the_inventory_comes_first(client: TestClient, pauses: list) -> None:
    container = client.app.state.container
    known = records()
    asked: list = []

    def page(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params['startIndex'])

        return httpx.Response(200, json={'totalResults': len(known), 'vulnerabilities': known[start:start + 2]})

    assert client.get(f'{API}/recent').json() == {'as_of': None, 'last_7_days': 0, 'last_30_days': 0, 'matching': 0, 'without_product': 0, 'items': []}

    created = client.post(f'{workspace_url()}/assets', json={'type': 'technology', 'value': 'nginx'})

    assert created.status_code == 201, created.text

    container.cve_transport = sources(asked, page)
    state = client.post(f'{API}/library').json()

    assert state['recent_at'] and state['recent_failed'] is False
    assert [request.url.params['startIndex'] for request in asked] == ['0', '2', '4'] and len(pauses) == 2 and all(cve_recent.APART - 2 < pause <= cve_recent.APART for pause in pauses)
    assert {name for request in asked for name in request.url.params} == {'pubStartDate', 'pubEndDate', 'resultsPerPage', 'startIndex'}

    view = client.get(f'{API}/recent').json()

    assert (view['as_of'], view['last_7_days'], view['last_30_days'], view['matching'], view['without_product']) == (state['recent_at'], 2, 5, 2, 2)
    assert [item['cve_id'] for item in view['items']] == ['CVE-2026-0005', 'CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0002', 'CVE-2024-0001']

    _published, first, unrated, _other, exploited = view['items']

    assert (first['technologies'], first['severity'], first['score'], first['cvss_version'], first['summary']) == (['nginx'], 'high', 9.8, '3.1', 'About CVE-2026-0001')
    assert (unrated['severity'], unrated['score'], unrated['cvss_version'], unrated['technologies']) == (None, None, None, [])
    assert exploited['exploited'] and not first['exploited']
    assert len(client.get(f'{API}/recent', params={'limit': 1}).json()['items']) == 1

    agent, _token = issue_token(client, preset='read_only')
    told = call(client, agent, 'cve_recent', limit=1)

    assert told['last_30_days'] == 5 and told['items'][0]['cve_id'] == 'CVE-2026-0005'


def test_a_page_that_breaks_once_is_asked_for_again(client: TestClient, pauses: list) -> None:
    asked: list = []
    known = records()[:2]
    client.app.state.container.cve_transport = sources(asked, lambda request: httpx.Response(503) if len(asked) == 1 else httpx.Response(200, json={'totalResults': 2, 'vulnerabilities': known}))

    assert client.post(f'{API}/library').json()['recent_failed'] is False
    assert len(asked) == 2 and len(pauses) == 1


@pytest.mark.parametrize('broken', [
    lambda request: httpx.Response(429),
    lambda request: httpx.Response(200, content=b'not json'),
    lambda request: httpx.Response(200, json={'totalResults': 9, 'vulnerabilities': []}),
])
def test_the_last_good_reading_stays_when_nvd_fails(client: TestClient, pauses: list, broken) -> None:
    container = client.app.state.container
    known = records()[:2]

    container.cve_transport = sources([], lambda request: httpx.Response(200, json={'totalResults': 2, 'vulnerabilities': known}))
    before = client.post(f'{API}/library').json()
    view = client.get(f'{API}/recent').json()

    container.cve_transport = sources([], broken)
    after = client.post(f'{API}/library').json()

    assert after['recent_failed'] is True and after['recent_at'] == before['recent_at'] and after['updated_at'] > before['updated_at']
    assert client.get(f'{API}/recent').json() == view and json.dumps(view).count('CVE-2026-') >= 2
