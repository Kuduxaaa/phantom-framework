"""
A scan given a session keeps it: sign-out addresses are left alone, in
links and in redirects, while a scan without one may open them. When the
site still answers with its sign-in page, the scan says so. Pages the
user opened before are crawled too.
"""

import asyncio

from typing import Any, Dict, List, Optional

import pytest

from aiohttp import web

from app.core.scope import ScopePolicy
from app.core.sign_out import signs_in, signs_out
from app.engines.base import ScanContext
from app.engines.crawler import CrawlerEngine
from app.engines.http import ScopedHTTPClient
from tests.scan_lab import Lab, serving


MENU = '<a href="/logout.php">Bye</a><a href="/leave">Leave</a><a href="/a.php">A</a><a href="/b.php">B</a><a href="/c.php">C</a>'


def site(lab: Lab, request: web.Request) -> web.Response:
    """
    One session, `s=good`, that `/logout.php` ends for good.
    """

    lab.requests.append(request.path_qs)

    if request.path == '/logout.php':
        lab.mode = 'ended'

    if request.path == '/leave':
        raise web.HTTPFound('/logout.php')

    if request.path == '/login.php':
        return web.Response(text='<form method="post"><input name="login"></form>', content_type='text/html')

    if lab.mode == 'ended' or request.cookies.get('s') != 'good':
        raise web.HTTPFound('/login.php')

    return web.Response(text=MENU, content_type='text/html')


def crawl(base: str, headers: Dict[str, str], known: Optional[List[str]] = None) -> Any:
    lines: List[str] = []

    async def log(_level: str, text: str) -> None:
        lines.append(text)

    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, headers=headers, follow_redirects=True)
        config = {'crawl': {'api_metadata': False}, 'http': {'concurrency': 1}}

        try:
            return await CrawlerEngine().run(ScanContext(1, f'{base}/', config, client, inputs={'known': known or []}, on_log=log))

        finally:
            await client.close()

    return asyncio.run(go()), lines


@pytest.mark.parametrize('url, ends', [
    ('http://a/logout.php', True), ('http://a/user/sign-out', True), ('http://a/?action=logout', True),
    ('http://a/blog/logouts-explained', False), ('http://a/portal.php', False),
])
def test_sign_out_addresses(url: str, ends: bool) -> None:
    assert signs_out(url) is ends


def test_sign_in_pages() -> None:
    assert signs_in('/login.php') and signs_in('/users/sign_in') and not signs_in('/authors/1')


def test_a_signed_in_scan_does_not_sign_itself_out() -> None:
    with serving(Lab(mode='open'), site) as lab:
        summary, lines = crawl(lab.url, {'Cookie': 's=good'})

    assert '/logout.php' not in lab.requests
    assert {'/a.php', '/b.php', '/c.php'} <= set(lab.requests)
    assert 'signed_out' not in summary
    assert any('/logout.php' in line and 'stay signed in' in line for line in lines)


def test_a_dead_session_is_said() -> None:
    with serving(Lab(mode='ended'), site) as lab:
        summary, lines = crawl(lab.url, {'Cookie': 's=good'}, [f'{lab.url}/a.php', f'{lab.url}/b.php'])

    assert summary['signed_out'] == 3
    assert any('sign-in page' in line for line in lines)


def test_without_a_session_nothing_is_left_out() -> None:
    with serving(Lab(mode='open'), site) as lab:
        summary, _lines = crawl(lab.url, {}, [f'{lab.url}/logout.php', f'{lab.url}/a.php', f'{lab.url}/b.php'])

    assert '/logout.php' in lab.requests and 'signed_out' not in summary


def test_pages_opened_before_are_crawled() -> None:
    with serving(Lab(mode='open'), site) as lab:
        summary, _lines = crawl(lab.url, {'Cookie': 's=good'}, [f'{lab.url}/hidden.php?id=1'])

    assert '/hidden.php?id=1' in lab.requests and summary['parameters'] == 1


def test_known_pages_come_from_the_history_of_that_site() -> None:
    """
    One address for every path and set of parameters, only of that host
    and port, and only pages.
    """

    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.models.base import Base
    from app.models import FlowSource
    from app.repositories.proxy_flow import ProxyFlowRepository

    def row(path: str, query: Optional[str] = None, **changes: Any) -> Dict[str, Any]:
        return {
            'source': FlowSource.PROXY, 'method': 'GET', 'scheme': 'http', 'host': 'lab.test', 'port': 80, 'path': path, 'query': query,
            'status_code': 200, 'mime_type': 'text/html', 'request_headers': [], 'response_headers': [], 'in_scope': True, **changes,
        }

    async def go() -> List[str]:
        engine = create_async_engine('sqlite+aiosqlite://')

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        async with async_sessionmaker(engine)() as session:
            flows = ProxyFlowRepository(session)

            for values in (
                row('/item.php', 'id=1'), row('/item.php', 'id=2'), row('/menu.php'), row('/other', host='else.test'), row('/port', port=81),
                row('/save', method='POST'), row('/gone', status_code=404), row('/pic', mime_type='image/png'), row('/scan', source=FlowSource.SCAN),
            ):
                await flows.insert_one(values)

            found = await flows.pages_of('http://lab.test/start', 50)

        await engine.dispose()

        return found

    assert asyncio.run(go()) == ['http://lab.test/menu.php', 'http://lab.test/item.php?id=2']
