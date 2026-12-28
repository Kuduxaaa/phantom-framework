"""
A scan's crawler starts also from the addresses the host's most recent
finished recon run found in a public web archive (`m10-code-and-autonomy.md`,
"Seed the crawler with the historical URLs."), reaching pages nothing on
the live site still links to. `crawl.historical` turns it off.
"""

import asyncio

from typing import Any, Dict, List

from aiohttp import web
from fastapi.testclient import TestClient

from app.core.scope import ScopePolicy
from app.engines.base import ScanContext
from app.engines.crawler import CrawlerEngine
from app.engines.http import ScopedHTTPClient
from app.models import ReconRun
from app.repositories import ReconRunRepository
from tests.scan_lab import Lab, serving
from tests.test_scan_scope_change import finished


def seed_runs(client: TestClient, runs: List[ReconRun]) -> None:
    async def go() -> None:
        async with client.app.state.container.session_factory() as session:
            session.add_all(runs)
            await session.commit()

    asyncio.run(go())


def test_archive_urls_of_reads_the_most_recent_completed_run(client: TestClient) -> None:
    """
    Only a completed run of the exact host counts, newest first, a
    missing `url` is skipped, and the result is capped.
    """

    seed_runs(client, [
        ReconRun(host='old.test', status='completed', result={'archive': {'urls': [{'url': 'http://old.test/a'}]}}),
        ReconRun(host='example.test', status='running', result={'archive': {'urls': [{'url': 'http://example.test/notyet'}]}}),
        ReconRun(host='example.test', status='completed', result={}),
        ReconRun(host='example.test', status='completed', result={'archive': {'urls': [
            {'url': 'http://example.test/one'}, {'url': 'http://example.test/two'}, {'notable': True},
        ]}}),
    ])

    async def go() -> Dict[str, Any]:
        async with client.app.state.container.session_factory() as session:
            repo = ReconRunRepository(session)

            return {
                'example': await repo.archive_urls_of('example.test', 10),
                'capped':  await repo.archive_urls_of('example.test', 1),
                'none':    await repo.archive_urls_of('nowhere.test', 10),
            }

    found = asyncio.run(go())

    assert found['example'] == ['http://example.test/one', 'http://example.test/two']
    assert found['capped'] == ['http://example.test/one']
    assert found['none'] == []


def unlinked(lab: Lab, request: web.Request) -> web.Response:
    lab.requests.append(request.path_qs)

    if request.path in ('/robots.txt', '/sitemap.xml'):
        raise web.HTTPNotFound()

    return web.Response(text='<html><body>Nothing links anywhere.</body></html>', content_type='text/html')


def test_the_crawler_engine_logs_and_visits_archived_addresses() -> None:
    """
    `context.inputs['archived']` is a crawl seed like any other, reaching
    a page nothing on the site links to, and is named in the log apart
    from a returning visitor's own history.
    """

    with serving(Lab(mode='plain'), unlinked) as lab:
        lines: List[str] = []

        async def log(_level: str, text: str) -> None:
            lines.append(text)

        async def go() -> Dict[str, Any]:
            client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)
            config = {'crawl': {'depth': 1, 'max_pages': 5, 'api_metadata': False, 'menus': False}}

            try:
                return await CrawlerEngine().run(ScanContext(1, f'{lab.url}/', config, client, inputs={'archived': [f'{lab.url}/promo-2024']}, on_log=log))

            finally:
                await client.close()

        asyncio.run(go())

    assert '/promo-2024' in lab.requests
    assert any('a public web archive remembers' in line for line in lines)


def test_a_scan_is_seeded_from_the_hosts_recent_archive_urls(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='plain'), unlinked) as lab:
        seed_runs(client, [ReconRun(host='127.0.0.1', status='completed', result={'archive': {'urls': [{'url': f'{lab.url}/promo-2024', 'seen': '2019-01', 'notable': False, 'params': False}]}})])

        target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
        payload = {'target_id': target['id'], 'url': f'{lab.url}/', 'config': {'engines': ['crawler'], 'crawl': {'depth': 1, 'max_pages': 5, 'api_metadata': False, 'menus': False}}}

        scan = finished(client, client.post('/api/v1/scans', json=payload).json()['id'])

    assert scan['status'] == 'completed', scan
    assert '/promo-2024' in lab.requests


def test_turning_historical_off_skips_the_archive_seed(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='plain'), unlinked) as lab:
        seed_runs(client, [ReconRun(host='127.0.0.1', status='completed', result={'archive': {'urls': [{'url': f'{lab.url}/never-seeded', 'seen': '2019-01', 'notable': False, 'params': False}]}})])

        target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
        payload = {'target_id': target['id'], 'url': f'{lab.url}/', 'config': {'engines': ['crawler'], 'crawl': {'depth': 1, 'max_pages': 5, 'api_metadata': False, 'menus': False, 'historical': False}}}

        scan = finished(client, client.post('/api/v1/scans', json=payload).json()['id'])

    assert scan['status'] == 'completed', scan
    assert '/never-seeded' not in lab.requests
