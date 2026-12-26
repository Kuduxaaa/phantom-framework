"""
Scan comparison, re-run and diagnostics: what a scan observed is
compared with the previous scan of the target (new, persisting, gone,
each linked to its finding), a re-run queues the same scan through the
same checks, and the diagnostics document carries the configuration,
summary and log.
"""

import asyncio

from types import SimpleNamespace

from fastapi.testclient import TestClient

from app.models import Scan, ScanStatus, ScanType
from app.schemas.scan import ScanRerun
from app.services.scan_compare import ScanCompareService
from tests.annotations_support import target, workspace_url


def stored_scan(client: TestClient, target_id: int, observed: list, *, endpoints: int = 1) -> int:
    async def store() -> int:
        async with client.app.state.container.session_factory() as session:
            scan = Scan(
                target_id=target_id, scan_type=ScanType.VULNERABILITY_SCAN, status=ScanStatus.COMPLETED,
                config={'engines': ['crawler', 'signature'], 'url': 'http://127.0.0.1/', 'signatures': {'ids': ['fixture-only']}},
                result_summary={'observed': observed, 'log': [{'level': 'info', 'text': 'done'}],
                                'crawler': {'pages_crawled': 1, 'endpoints': endpoints}, 'signature': {'signatures': 1}},
            )
            session.add(scan)
            await session.commit()

            return scan.id

    return client.portal.call(store)


def test_compare_rerun_and_diagnostics(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/scans'
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'Old XSS', 'affected_url': 'http://127.0.0.1/a'}).json()

    first = stored_scan(client, host['id'], [{'signature_pk': None, 'title': 'Old XSS', 'severity': 'high', 'url': 'http://127.0.0.1/a'}, {'signature_pk': None, 'title': 'Fixed bug', 'severity': 'low', 'url': 'http://127.0.0.1/b'}])
    second = stored_scan(client, host['id'], [{'signature_pk': None, 'title': 'old xss', 'severity': 'high', 'url': 'http://127.0.0.1/a'}, {'signature_pk': None, 'title': 'New SQLi', 'severity': 'critical', 'url': 'http://127.0.0.1/c'}])

    compared = client.get(f'{base}/{second}/compare').json()

    assert compared['other_id'] == first
    assert [item['title'] for item in compared['new']] == ['New SQLi']
    assert [(item['url'], item['finding_id']) for item in compared['persisting']] == [('http://127.0.0.1/a', finding['id'])]
    assert [item['title'] for item in compared['gone']] == ['Fixed bug']
    assert client.get(f'{base}/{first}/compare').json()['other_id'] is None

    diagnostics = client.get(f'{base}/{second}/diagnostics')

    assert diagnostics.status_code == 200 and 'attachment' in diagnostics.headers['content-disposition']
    assert diagnostics.json()['config']['url'] == 'http://127.0.0.1/' and diagnostics.json()['log'][0]['text'] == 'done'

    rerun = client.post(f'{base}/{second}/rerun')

    assert rerun.status_code == 202, rerun.text
    assert rerun.json()['id'] not in (first, second) and rerun.json()['config']['url'] == 'http://127.0.0.1/'

    client.patch('/api/v1/workspace', json={'scope_rules': {'in': ['elsewhere.test'], 'out': []}})

    assert client.post(f'{base}/{second}/rerun').status_code in (403, 409, 422)


def test_a_rerun_takes_new_headers_and_keeps_the_other_settings(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    config = {'engines': ['crawler'], 'http': {'concurrency': 3, 'headers': {'Authorization': 'Bearer old', 'X-Team': 'red'}}}
    first = client.post('/api/v1/scans', json={'target_id': host['id'], 'url': 'http://127.0.0.1:9/', 'config': config}).json()['id']
    http = lambda response: response.json()['config']['http']

    assert http(client.post(f'/api/v1/scans/{first}/rerun'))['headers'] == config['http']['headers']

    changed = http(client.post(f'/api/v1/scans/{first}/rerun', json={'headers': {'Authorization': 'Bearer new'}}))

    assert changed['headers'] == {'Authorization': 'Bearer new'} and changed['concurrency'] == 3
    assert client.post(f'/api/v1/scans/{first}/rerun', json={'headers': {'bad name': 'x'}}).status_code == 422


def test_insufficient_crawl_coverage_does_not_mark_prior_findings_gone(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    previous = stored_scan(client, host['id'], [{'title': 'Previous finding', 'severity': 'low', 'url': 'http://127.0.0.1/catalog'}])
    current = stored_scan(client, host['id'], [], endpoints=0)

    compared = client.get(f'{workspace_url()}/scans/{current}/compare').json()
    assert compared['other_id'] == previous
    assert compared['partial'] is True
    assert compared['gone'] == []


def test_compare_counts_a_weakness_once_and_survives_a_deleted_finding(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/scans'
    url = 'http://127.0.0.1/search'
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'Reflected XSS', 'affected_url': url}).json()
    leak = {'signature_pk': None, 'title': 'Leak', 'severity': 'high', 'url': 'http://127.0.0.1/orders/1', 'finding_id': 9999}

    stored_scan(client, host['id'], [leak])
    second = stored_scan(client, host['id'], [
        {'signature_pk': 1, 'title': 'XSS one', 'severity': 'high', 'url': url, 'finding_id': finding['id']},
        {'signature_pk': 2, 'title': 'XSS two', 'severity': 'high', 'url': url, 'finding_id': finding['id']},
        {**leak, 'finding_id': 9998},
    ])

    compared = client.get(f'{base}/{second}/compare').json()

    assert [(item['title'], item['finding_id']) for item in compared['new']] == [('Reflected XSS', finding['id'])]
    assert [(item['title'], item['finding_id']) for item in compared['persisting']] == [('Leak', None)]
    assert compared['gone'] == []


def test_an_issue_recorded_again_is_still_present_not_new(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1/search'
    old, again = (client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'Reflected XSS', 'affected_url': url}).json()['id'] for _ in range(2))
    seen = {'signature_pk': None, 'title': 'Reflected XSS', 'severity': 'high', 'url': url}

    stored_scan(client, host['id'], [{**seen, 'finding_id': old}])
    second = stored_scan(client, host['id'], [{**seen, 'finding_id': old}, {**seen, 'finding_id': again}])

    compared = client.get(f'{workspace_url()}/scans/{second}/compare').json()

    assert compared['new'] == [] and [item['title'] for item in compared['persisting']] == ['Reflected XSS'] and compared['gone'] == []


def test_a_rerun_of_a_scan_older_than_menus_opens_them() -> None:
    """
    A saved scan that never had the setting opens menus like a new scan; one
    that had it off keeps it off.
    """

    queued = []

    class Service(ScanCompareService):
        def __init__(self, crawl: dict) -> None:
            self.crawl = crawl

        async def get(self, _scan_id: int):
            return SimpleNamespace(target_id=1, config={'url': 'http://127.0.0.1/', 'crawl': self.crawl})

        async def create(self, payload):
            queued.append(payload.config.crawl)

    for crawl in ({'depth': 2}, {'depth': 2, 'menus': False}):
        asyncio.run(Service(crawl).rerun(1))

    asyncio.run(Service({'depth': 2, 'menus': False, 'max_pages': 100}).rerun(1, ScanRerun(menus=True, max_pages=300)))

    assert [(crawl.depth, crawl.menus, crawl.max_pages) for crawl in queued] == [(2, True, 100), (2, False, 100), (2, True, 300)]
