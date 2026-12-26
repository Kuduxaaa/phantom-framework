"""
What a scan sends, as the scan page shows it: requests and pages are
served for the scan, announced in batches, linked to the history, and kept
out of the scan's summary; credentials in addresses are masked.
"""

import asyncio

from fastapi.testclient import TestClient

from app.runtime.scan_traffic import INTERVAL, MAX_PAGES, ScanTraffic
from tests.test_scan_history import history, scan


class Bus:
    def __init__(self) -> None:
        self.events: list = []

    async def emit(self, kind: str, data: dict, ) -> None:
        self.events.append((kind, data))


def add(traffic: ScanTraffic, url: str, status: int = 200) -> dict:
    return traffic.add(method='GET', url=url, status=status, duration=5, size=10, mime='text/html; charset=utf-8')


def test_a_finished_scan_keeps_what_it_sent(client: TestClient, workspace: dict) -> None:
    done = scan(client, workspace, record=True)
    traffic = client.get(f'/api/v1/scans/{done["id"]}/traffic').json()
    flows = {row['id'] for row in history(client, workspace, 'source:scan')}

    assert 'traffic' not in done['result_summary']
    assert traffic['sent'] == len(traffic['requests']) > 0
    assert {row['flow_id'] for row in traffic['requests']} == flows
    assert traffic['pages'] and traffic['pages'][0]['stage'] == 'crawler'


def test_unrecorded_requests_are_shown_without_a_flow(client: TestClient, workspace: dict) -> None:
    done = scan(client, workspace, record=False)
    traffic = client.get(f'/api/v1/scans/{done["id"]}/traffic').json()

    assert traffic['requests'] and all(row['flow_id'] is None for row in traffic['requests'])


def test_agents_do_not_read_it(client: TestClient, workspace: dict) -> None:
    refused = client.get('/api/v1/scans/1/traffic', headers={'Authorization': 'Bearer phx_agent'})

    assert refused.status_code in (401, 403)


def test_requests_are_announced_together() -> None:
    async def run() -> list:
        bus = Bus()
        traffic = ScanTraffic(bus, 7)
        traffic.stage = 'crawler'
        row = add(traffic, 'http://a.test/list?page=1&sort=')
        add(traffic, 'http://a.test/list?page=2')
        add(traffic, 'http://a.test/none', 404)

        await asyncio.sleep(INTERVAL * 2)
        traffic.linked([(row, 42)])
        await traffic.close()

        return bus.events

    (kind, first), (_kind, second) = asyncio.run(run())

    assert kind == 'scan.traffic' and first['scan_id'] == 7 and first['sent'] == 3
    assert [row['status'] for row in first['requests']] == [200, 200, 404]
    assert first['pages'] == [{'url': 'http://a.test/list', 'status': 200, 'mime': 'text/html', 'hits': 2, 'params': ['page', 'sort'], 'stage': 'crawler'}]
    assert second['links'] == [[1, 42]] and second['requests'] == []


def test_what_signatures_guess_is_a_page_only_when_it_answers() -> None:
    async def run() -> list:
        traffic = ScanTraffic(Bus(), 7)
        traffic.stage = 'signature'

        for path, status in (('/.env', 404), ('/old', 302), ('/admin', 403), ('/backup.zip', 200)):
            add(traffic, f'http://a.test{path}', status)

        await traffic.close()

        return [page['url'] for page in traffic.snapshot()['pages']]

    assert asyncio.run(run()) == ['http://a.test/admin', 'http://a.test/backup.zip']


def test_a_built_in_check_adds_no_page_for_its_test_values() -> None:
    async def run() -> None:
        traffic = ScanTraffic(Bus(), 1)

        traffic.stage = 'crawler'
        traffic.add('GET', 'http://shop.test/user/7', 200, 1, 1, 'text/html')
        traffic.stage = 'injection'
        traffic.add('GET', 'http://shop.test/user/7%20AND%201%3D1', 200, 1, 1, 'text/html')
        traffic.add('GET', 'http://shop.test/user/7', 403, 1, 1, 'text/html')

        pages = traffic.snapshot()['pages']

        assert [(page['url'], page['status'], page['hits']) for page in pages] == [('http://shop.test/user/7', 200, 2)]

        await traffic.close()

    asyncio.run(run())


def test_credentials_are_masked_and_pages_bounded() -> None:
    async def run() -> dict:
        traffic = ScanTraffic(Bus(), 7)
        traffic.stage = 'crawler'
        add(traffic, 'http://user:hunter2@a.test/?access_token=abcdef0123456789abcdef')

        for number in range(MAX_PAGES + 5):
            add(traffic, f'http://a.test/{number}')

        await traffic.close()

        return {**traffic.snapshot(), 'first': list(traffic._pages.values())[0], 'shown': traffic.add('GET', 'http://a.test/?access_token=abcdef0123456789abcdef', 200, 1, 1, '')}

    kept = asyncio.run(run())

    assert len(kept['pages']) == MAX_PAGES
    assert 'hunter2' not in kept['first']['url']
    assert 'abcdef0123456789abcdef' not in kept['shown']['url']
