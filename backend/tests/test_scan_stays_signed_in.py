"""
A scan given a session stays signed in on a site whose addresses say
nothing in English: the session is told from what the site answers with
it and without it. The address that ends it is named, left alone in the
next scan and, with a login recipe, survived. Pages the user opened
before are crawled too.
"""

import asyncio
import time

from typing import Any, Dict, List, Optional

import pytest

from aiohttp import web
from fastapi.testclient import TestClient

from app.core.scope import ScopePolicy
from app.core.sessions.profile import ProfileValues
from app.core.sign_out import signs_out
from app.engines.base import ScanContext
from app.engines.crawler import CrawlerEngine
from app.engines.http import ScopedHTTPClient
from app.engines.session_watch import SessionLost, SessionWatch
from tests.annotations_support import target
from tests.scan_lab import Lab, serving


MENU = '<a href="/gasvla.asp">გასვლა</a><a href="/a.asp">A</a><a href="/b.asp">B</a><a href="/c.asp?id=1">C</a>'


class Site(Lab):
    """
    A site in Georgian transliteration. `/gasvla.asp` ends the session,
    `POST /shesvla.asp` starts a new one, strangers are sent to
    `/shesvla.asp` or, on a `quiet` site, get the same address with
    other words. Every answer carries a changing token.
    """

    session = 1
    alive = True


def answer(lab: Site, request: web.Request) -> web.Response:
    signed = lab.alive and request.cookies.get('s') == str(lab.session)
    lab.requests.append(f'{"in" if signed else "out"} {request.path_qs}')
    token = f'<i>{len(lab.requests)}token</i>'

    if request.path in ('/robots.txt', '/sitemap.xml'):
        raise web.HTTPNotFound()

    if request.path == '/shesvla.asp' and request.method == 'POST':
        lab.session, lab.alive = lab.session + 1, True

        return web.Response(text='ok', headers={'Set-Cookie': f's={lab.session}; Path=/'})

    if request.path == '/gasvla.asp' and signed:
        lab.alive = False

    if lab.mode == 'public':
        return web.Response(text=f'{token}<p>same for everyone</p><a href="/a.asp">A</a>', content_type='text/html')

    if request.path == '/shesvla.asp' or (lab.mode == 'quiet' and not signed):
        return web.Response(text=f'{token}<p>shesvla paroli</p>', content_type='text/html')

    if not signed or not lab.alive:
        raise web.HTTPFound('/shesvla.asp')

    return web.Response(text=f'{token}<p>gamarjoba Bee kabineti</p>{MENU}', content_type='text/html')


def crawl(lab: Site, renews: bool = False, known: Optional[List[str]] = None, avoid: Optional[List[str]] = None) -> Any:
    lines: List[str] = []
    policy = ScopePolicy.from_rules({'in': ['127.0.0.1']})

    async def log(_level: str, text: str) -> None:
        lines.append(text)

    async def renew() -> ProfileValues:
        lab.session, lab.alive = lab.session + 1, True

        return ProfileValues(headers=(('Cookie', f's={lab.session}'),))

    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(policy, timeout=5, follow_redirects=True, profile=ProfileValues(headers=(('Cookie', 's=1'),)))
        client.avoid.update(avoid or [])
        stranger = ScopedHTTPClient(policy, timeout=5, follow_redirects=True)
        watch = SessionWatch(client, stranger, log, renew if renews else None)
        config = {'crawl': {'api_metadata': False}, 'http': {'concurrency': 10}}

        try:
            return await CrawlerEngine().run(ScanContext(1, f'{lab.url}/', config, client, inputs={'known': known or [], 'watch': watch}, on_log=log))

        finally:
            await client.close()
            await stranger.close()

    return asyncio.run(go()), lines


@pytest.mark.parametrize('url, ends', [
    ('http://a/logout.php', True), ('http://a/api/auth/logout', True), ('http://a/?action=logout', True),
    ('http://a/blog/logouts-explained', False), ('http://a/gasvla.asp', False),
])
def test_the_free_check_knows_only_the_usual_names(url: str, ends: bool) -> None:
    assert signs_out(url) is ends


@pytest.mark.parametrize('mode', ['redirect', 'quiet'])
def test_an_unnamed_sign_out_is_found_and_the_scan_goes_on(mode: str) -> None:
    """
    The account signs in again, the pages lost with the session are read
    again, and the address is not asked a third time.
    """

    with serving(Site(mode=mode), answer) as lab:
        summary, lines = crawl(lab, renews=True)

    assert {'in /a.asp', 'in /b.asp', 'in /c.asp?id=1'} <= set(lab.requests)
    assert summary['parameters'] == 1 and 'session_unsure' not in summary
    assert sum(line.endswith('/gasvla.asp') for line in lab.requests) == 2
    assert any(line.startswith('/gasvla.asp ended the session') for line in lines), lines


def test_without_a_way_to_sign_in_the_scan_stops_and_names_it() -> None:
    with serving(Site(mode='redirect'), answer) as lab:
        with pytest.raises(SessionLost, match='gasvla'):
            crawl(lab)


def test_a_known_address_is_not_asked_again() -> None:
    with serving(Site(mode='redirect'), answer) as lab:
        summary, _lines = crawl(lab, avoid=['/gasvla.asp'])

    assert not any('gasvla' in line for line in lab.requests) and summary['pages_crawled'] == 4


def test_a_session_that_changes_nothing_is_said() -> None:
    with serving(Site(mode='public'), answer) as lab:
        summary, lines = crawl(lab)

    assert summary['session_unsure'] is True and any('may have expired' in line for line in lines)


def test_an_error_is_not_taken_for_a_lost_session() -> None:
    policy = ScopePolicy.from_rules({'in': ['127.0.0.1']})

    def flaky(lab: Site, request: web.Request) -> web.Response:
        return web.Response(status=503, text='busy') if lab.mode == 'busy' else answer(lab, request)

    async def go(lab: Site) -> bool:
        async def log(*_: str) -> None:
            pass

        client = ScopedHTTPClient(policy, timeout=5, headers={'Cookie': 's=1'})
        stranger = ScopedHTTPClient(policy, timeout=5)
        watch = SessionWatch(client, stranger, log)

        try:
            assert await watch.learn([f'{lab.url}/'])
            lab.mode = 'busy'

            return await watch.alive()

        finally:
            await client.close()
            await stranger.close()

    with serving(Site(mode='redirect'), flaky) as lab:
        assert asyncio.run(go(lab))


def test_a_scan_signs_in_again_with_the_login_recipe(client: TestClient, workspace: dict) -> None:
    """
    From the API: the account's recipe is used, and the next scan of the
    target knows the address from the start.
    """

    with serving(Site(mode='redirect'), answer) as lab:
        pid = client.post('/api/v1/session-profiles', json={'name': 'bee', 'cookies': [{'name': 's', 'value': '1', 'domain': '127.0.0.1', 'path': '/', 'host_only': True}]}).json()['id']
        client.put(f'/api/v1/session-profiles/{pid}/login', json={'recipe': {'steps': [{'method': 'POST', 'url': f'{lab.url}/shesvla.asp', 'expect_status': 200}]}, 'secrets': []})
        assert client.post(f'/api/v1/session-profiles/{pid}/login/run').json()['ok']

        target_id = target(client, '127.0.0.1')['id']

        def scan() -> dict:
            lab.requests.clear()
            made = client.post('/api/v1/scans', json={
                'target_id': target_id, 'url': f'{lab.url}/',
                'config': {'engines': ['crawler'], 'crawl': {'browser': False, 'api_metadata': False}, 'http': {'session_profile_id': pid}, 'access': {'enabled': False}},
            }).json()

            for _ in range(100):
                done = client.get(f'/api/v1/scans/{made["id"]}').json()

                if done['status'] in ('completed', 'failed'):
                    return done

                time.sleep(0.1)

            return done

        first = scan()

        assert first['status'] == 'completed', first
        assert first['result_summary']['ends_session'] == ['/gasvla.asp']
        assert 'in /c.asp?id=1' in lab.requests

        second = scan()

        assert second['status'] == 'completed' and not any('gasvla' in line for line in lab.requests)


def test_pages_opened_before_are_crawled() -> None:
    with serving(Site(mode='redirect'), answer) as lab:
        summary, _lines = crawl(lab, known=[f'{lab.url}/hidden.asp?id=1'], avoid=['/gasvla.asp'])

    assert 'in /hidden.asp?id=1' in lab.requests and summary['parameters'] == 2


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


def test_session_probes_put_the_telling_pages_first() -> None:
    from app.engines.crawler import session_probes

    chosen = session_probes(
        ['http://a/', 'http://a/about', 'http://a/deep/page/here', 'http://other/x'],
        ['/search?q={{payload}}', '/api/orders?id={{payload}}'],
        'http://a/',
        limit=5,
    )

    assert chosen[0] == 'http://a/api/orders?id=1'
    assert 'http://other/x' not in chosen
    assert chosen.index('http://a/deep/page/here') < chosen.index('http://a/')


def test_a_session_is_verified_from_an_api_even_when_pages_look_the_same() -> None:
    """
    A site whose pages are the same for everyone but whose API answers by
    who is asking: the session is confirmed from the API, not called
    expired.
    """

    policy = ScopePolicy.from_rules({'in': ['127.0.0.1']})
    hits: List[str] = []

    async def handler(request: web.Request) -> web.Response:
        signed = request.cookies.get('s') == '1'
        hits.append(f'{"in" if signed else "out"} {request.path}')

        if request.path == '/api/me':
            if not signed:
                return web.Response(status=401, text='{"error":"unauthorized"}', content_type='application/json')

            return web.Response(text='{"user":"bee"}', content_type='application/json')

        return web.Response(text='<p>Welcome</p><a href="/api/me">me</a><a href="/about">about</a>', content_type='text/html')

    async def go() -> Dict[str, Any]:
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = runner.addresses[0][1]

        client = ScopedHTTPClient(policy, timeout=5, follow_redirects=True, profile=ProfileValues(headers=(('Cookie', 's=1'),)))
        stranger = ScopedHTTPClient(policy, timeout=5, follow_redirects=True)
        lines: List[str] = []

        async def log(_level: str, text: str) -> None:
            lines.append(text)

        watch = SessionWatch(client, stranger, log)
        config = {'crawl': {'api_metadata': False}, 'http': {'concurrency': 10}}

        try:
            summary = await CrawlerEngine().run(ScanContext(1, f'http://127.0.0.1:{port}/', config, client, inputs={'watch': watch}, on_log=log))

            return {'summary': summary, 'marker': watch.marker is not None, 'lines': lines}

        finally:
            await client.close()
            await stranger.close()
            await runner.cleanup()

    result = asyncio.run(go())

    assert result['marker'] is True
    assert 'session_unsure' not in result['summary']
    assert not any('may have expired' in line for line in result['lines'])
    assert 'in /api/me' in hits and 'out /api/me' in hits
