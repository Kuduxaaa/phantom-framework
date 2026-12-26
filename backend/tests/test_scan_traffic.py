"""
What a scan sends, as the scan page shows it: requests and pages are
served for the scan, announced in batches, linked to the history, and kept
out of the scan's summary; credentials in addresses are masked.
"""

import asyncio

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.config import Settings
from app.database import build_engine
from app.models import ProxyFlow, Scan, ScanStatus, ScanType, Target
from app.models.proxy_flow import FlowSource
from app.repositories import ProxyFlowRepository
from app.runtime.scan_traffic import INTERVAL, KEPT_REQUESTS, MAX_PAGES, ScanTraffic
from tests.test_scan_history import history, scan


class Bus:
    def __init__(self) -> None:
        self.events: list = []

    async def emit(self, kind: str, data: dict, ) -> None:
        self.events.append((kind, data))


def add(traffic: ScanTraffic, url: str, status: int = 200) -> dict:
    return traffic.add(method='GET', url=url, status=status, duration=5, size=10, mime='text/html; charset=utf-8')


def test_page_evidence_outlives_the_request_window() -> None:
    async def run() -> None:
        traffic = ScanTraffic(Bus(), 7)
        traffic.stage = 'crawler'
        first = add(traffic, 'http://a.test/file?access_token=abcdef0123456789abcdef')
        for _ in range(KEPT_REQUESTS):
            add(traffic, 'http://a.test/other')

        saved = traffic.snapshot()
        assert first not in saved['requests']
        assert saved['first']['http://a.test/file'] == first
        assert 'abcdef0123456789abcdef' not in str(saved['first'])
        assert saved['flow_ids'] == []

        traffic.linked([(first, 42)])
        await traffic.close()
        assert traffic.snapshot()['flow_ids'] == [42]
        assert 'http://a.test/file' not in traffic.snapshot()['first']
        assert saved['first']['http://a.test/file']['flow_id'] is None

    asyncio.run(run())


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


def test_a_page_gives_its_own_requests_from_the_history(client: TestClient, workspace: dict) -> None:
    done = scan(client, workspace, record=True)
    sent = client.get(f'/api/v1/scans/{done["id"]}/traffic').json()['requests']
    host = sent[0]['url'].split('/')[2]
    ask = lambda id, place: client.get(f'/api/v1/scans/{id}/traffic/page', params={'place': place})

    rows = ask(done['id'], host).json()

    assert [row['flow_id'] for row in rows] == sorted(row['flow_id'] for row in sent)
    assert {row['url'] for row in rows} == {row['url'] for row in sent}
    assert ask(done['id'], f'{host}/no-such-page').json() == []
    assert ask(done['id'], 'a.test:port').status_code == 422
    assert ask(9999, host).status_code == 404


def test_a_page_is_its_path_and_what_is_below(client: TestClient, settings: Settings) -> None:
    async def run() -> list:
        engine = build_engine(settings.DATABASE_URL)
        start = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)

        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            for path, minute, source in (('/a_b', 1, FlowSource.SCAN), ('/a_b/c', 2, FlowSource.SCAN), ('/a_bc', 3, FlowSource.SCAN), ('/axb/c', 4, FlowSource.SCAN), ('/a_b', 5, FlowSource.PROXY), ('/a_b', 90, FlowSource.SCAN)):
                session.add(ProxyFlow(source=source, method='GET', scheme='http', host='a.test', port=80, path=path, in_scope=True, created_at=start + timedelta(minutes=minute)))

            await session.commit()
            flows = await ProxyFlowRepository(session).scan_requests('a.test/a_b', start, start + timedelta(hours=1), 10)
            repository = ProxyFlowRepository(session)
            only_second = await repository.scan_requests('a.test/a_b', start, None, 10, flow_ids=[flows[1].id])
            assert [flow.id for flow in only_second] == [flows[1].id]
            assert await repository.scan_requests('a.test/a_b', start, None, 10, flow_ids=[]) == []

        await engine.dispose()

        return [flow.path for flow in flows]

    assert asyncio.run(run()) == ['/a_b', '/a_b/c']


def test_page_history_separates_overlapping_runs(client: TestClient, settings: Settings, workspace: dict) -> None:
    async def seed() -> list:
        engine = build_engine(settings.DATABASE_URL)
        start = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            target = Target(identifier='a.test')
            flow = ProxyFlow(source=FlowSource.SCAN, method='GET', scheme='http', host='a.test', port=80,
                             path='/file', in_scope=True, created_at=start, status_code=200)
            session.add_all([target, flow])
            await session.flush()
            traffic = ScanTraffic(Bus(), 1)
            add(traffic, 'http://a.test/file', 403)
            add(traffic, 'http://a.test/other')
            await traffic.close()
            summaries = [
                {'traffic': traffic.snapshot(1)},
                {'traffic': {'flow_ids': [flow.id]}, 'recorded_requests': 1},
                {'traffic': {}, 'recorded_requests': 1},
            ]
            runs = [Scan(target_id=target.id, scan_type=ScanType.WEB_CRAWL, status=ScanStatus.COMPLETED,
                         started_at=start, completed_at=start + timedelta(seconds=2), result_summary=summary)
                    for summary in summaries]
            session.add_all(runs)
            await session.commit()
        await engine.dispose()
        return [run.id for run in runs]

    results = []
    for scan_id in asyncio.run(seed()):
        response = client.get(f'/api/v1/scans/{scan_id}/traffic/page', params={'place': 'a.test/file'})
        assert response.status_code == 200
        results.append([(row['status'], row['flow_id'] is not None) for row in response.json()])

    assert results == [[(403, False)], [(200, True)], []]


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
