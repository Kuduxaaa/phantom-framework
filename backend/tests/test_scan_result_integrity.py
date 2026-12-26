import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.events import InMemoryEventBus
from app.core.scan_coverage import RequestCoverage, scan_coverage
from app.core.scope import ScopePolicy
from app.core.sessions.cookies import SessionCookies
from app.core.sessions.profile import JarCookie, ProfileValues
from app.engines.http import ScopedHTTPClient
from app.runtime.scan_traffic import ScanTraffic


@pytest.fixture
def coverage_site():
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == '/rotate':
                self.redirect('/members/preferences', cookie='fixture_session=valid; Path=/')
                return
            if path == '/expire':
                self.redirect('/catalog', cookie='fixture_session=; Max-Age=0; Path=/')
                return
            if path == '/set-scoped':
                self.send_response(200)
                self.send_header('Set-Cookie', 'fixture_session=scoped; Path=/catalog')
                self.send_header('Set-Cookie', 'secret=secure; Secure; Path=/')
                self.send_header('Set-Cookie', 'theme=blue; Path=/')
                self.end_headers()
                return
            if path == '/private' or (path.startswith('/members/') and self.headers.get('Cookie') != 'fixture_session=valid'):
                self.redirect('/account')
                return
            if path == '/members/start':
                self.redirect('/members/preferences')
                return

            pages = {
                '/account': '<form method="post"><input name="key" type="password"></form>',
                '/catalog': '<a href="?category=books#first">One</a><a href="?category=books#second">Two</a>'
                            '<form method="post" action="/save"><input name="title"><textarea name="note"></textarea></form>',
                '/members/preferences': '<a href="/members/details">Details</a><a href="/logout">Sign out</a>'
                                        '<form method="post" action="/members/save"><input name="timezone"></form>',
                '/members/details': '<form method="post" action="/members/save">'
                                    '<input name="timezone"><textarea name="display_name"></textarea></form>',
            }
            self.send_response(200 if path in pages else 404)
            self.send_header('Content-Type', 'text/html')
            self.end_headers()
            self.wfile.write(pages.get(path, '').encode())

        def redirect(self, path: str, *, cookie: str | None = None):
            self.send_response(302)
            self.send_header('Location', path)
            if cookie:
                self.send_header('Set-Cookie', cookie)
            self.end_headers()

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Site) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


def read_crawl(client: TestClient, target_id: int, url: str, *, max_pages: int = 10, session_profile_id: int | None = None) -> dict:
    response = client.post('/api/v1/scans', json={
        'target_id': target_id,
        'url': url,
        'config': {
            'engines': ['crawler'],
            'crawl': {'depth': 2, 'max_pages': max_pages, 'api_metadata': False, 'browser': False},
            'http': {'record_history': False, 'follow_redirects': True, 'session_profile_id': session_profile_id},
            'access': {'enabled': False},
        },
    })
    assert response.status_code == 202, response.text
    address = f'/api/v1/scans/{response.json()["id"]}'
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        scan = client.get(address).json()
        if scan['status'] not in ('queued', 'running'):
            return scan
        time.sleep(0.05)
    pytest.fail('Crawler fixture did not finish')


def test_scan_reports_sign_in_redirect_and_public_forms_as_distinct_outcomes(client: TestClient, workspace: dict, coverage_site: str):
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    closed = read_crawl(client, target['id'], f'{coverage_site}/private')
    public = read_crawl(client, target['id'], f'{coverage_site}/catalog')

    closed_summary = closed['result_summary']
    assert closed['status'] == 'completed'
    assert closed_summary['coverage'] == {'outcome': 'authentication_required', 'reasons': ['redirect_to_password_page']}
    assert closed_summary['request_metrics']['http_statuses'] == {'302': 1, '200': 1}
    assert closed_summary['request_metrics']['crawler_redirects_to_password_pages'] == 1
    assert closed_summary['crawler']['form_fields_by_method'] == {'POST': 1}
    assert closed_summary['crawler']['parameters'] == 0

    public_summary = public['result_summary']
    assert public_summary['coverage']['outcome'] == 'discovery_only'
    assert public_summary['crawler']['addresses_tried'] == 2
    assert public_summary['crawler']['form_fields_by_method'] == {'POST': 2}
    assert public_summary['crawler']['parameters'] == 1
    assert public_summary['crawler']['endpoints'] == 1
    assert public_summary['request_metrics']['http_statuses'] == {'200': 2}

    again = read_crawl(client, target['id'], f'{coverage_site}/catalog')['result_summary']
    assert again['crawler'] == public_summary['crawler']
    assert again['request_metrics'] == public_summary['request_metrics']

    capped = read_crawl(client, target['id'], f'{coverage_site}/catalog', max_pages=1)['result_summary']
    assert capped['crawler']['addresses_tried'] == 1
    assert capped['coverage'] == {'outcome': 'partially_completed', 'reasons': ['crawler_address_limit']}

    diagnostics = client.get(f'/api/v1/scans/{closed["id"]}/diagnostics').json()['summary']
    assert diagnostics['coverage'] == closed_summary['coverage']
    assert diagnostics['request_metrics'] == closed_summary['request_metrics']


@pytest.mark.parametrize(('session', 'outcome', 'fields'), [
    ('valid', 'discovery_only', 2),
    ('stale', 'authentication_required', 1),
])
def test_saved_session_controls_which_post_forms_are_discovered(client: TestClient, workspace: dict, coverage_site: str, session: str, outcome: str, fields: int):
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    account = client.post('/api/v1/session-profiles', json={'name': 'Fixture profile', 'cookies': [
        {'name': 'fixture_session', 'value': session, 'domain': '127.0.0.1', 'path': '/', 'host_only': True},
    ]})
    assert account.is_success, account.text
    scan = read_crawl(client, target['id'], f'{coverage_site}/members/start', session_profile_id=account.json()['id'])
    summary = scan['result_summary']
    assert summary['coverage']['outcome'] == outcome
    assert summary['crawler']['form_fields_by_method'] == {'POST': fields}
    assert summary['crawler']['parameters'] == summary['crawler']['endpoints'] == 0

    requests = client.get(f'/api/v1/scans/{scan["id"]}/traffic').json()['requests']
    assert requests and {row['method'] for row in requests} == {'GET'}
    paths = {urlsplit(row['url']).path for row in requests if row['status'] == 200}
    assert ('/members/details' in paths) == (session == 'valid')
    assert not any(urlsplit(row['url']).path in ('/members/save', '/logout') for row in requests)


@pytest.mark.parametrize('saved_cookie', [False, True])
async def test_cookie_rotated_on_redirect_is_used_on_the_next_get(coverage_site: str, saved_cookie: bool):
    profile = ProfileValues(cookies=(JarCookie(name='fixture_session', value='stale', domain='127.0.0.1'),)) if saved_cookie else None
    cookies_by_path = {}

    async def observe(exchange: dict) -> None:
        headers = {name.lower(): value for name, value in exchange['headers']}
        cookies_by_path[urlsplit(exchange['url']).path] = headers.get('cookie')

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), profile=profile, follow_redirects=True, recorder=observe)
    try:
        response = await client.request('GET', f'{coverage_site}/rotate')
    finally:
        await client.close()

    assert cookies_by_path['/rotate'] == ('fixture_session=stale' if saved_cookie else None)
    assert cookies_by_path['/members/preferences'] == 'fixture_session=valid'
    assert response['status_code'] == 200
    assert urlsplit(response['url']).path == '/members/preferences'


@pytest.mark.parametrize('source', ['profile', 'profile_header', 'default_header'])
async def test_cookie_updates_expiration_and_session_isolation(coverage_site: str, source: str):
    saved = 'fixture_session=stale'
    profile = ProfileValues(cookies=(JarCookie('fixture_session', 'stale', '127.0.0.1', host_only=True),))
    if source == 'profile_header':
        profile = ProfileValues(headers=(('cOoKiE', saved),))
    if source == 'default_header':
        profile = None
    defaults = {'Cookie': saved} if profile is None else {}
    policy = ScopePolicy.from_rules({'in': ['127.0.0.1']})
    seen = []

    async def observe(exchange):
        seen.append([value for name, value in exchange['headers'] if name.lower() == 'cookie'])

    client = ScopedHTTPClient(policy, start=coverage_site, headers=defaults, profile=profile, follow_redirects=True, recorder=observe)
    try:
        await client.request('GET', f'{coverage_site}/rotate')
        await client.request('GET', f'{coverage_site}/members/details')
        await client.request('GET', f'{coverage_site}/expire')
        await client.request('GET', f'{coverage_site}/catalog')
        assert seen == [[saved], ['fixture_session=valid'], ['fixture_session=valid'], ['fixture_session=valid'], [], []]
        client.profile = ProfileValues(cookies=(JarCookie('fixture_session', 'renewed', '127.0.0.1'),))
        await client.request('GET', f'{coverage_site}/catalog')
        assert seen[-1] == ['fixture_session=renewed']
    finally:
        await client.close()

    other = ScopedHTTPClient(policy, headers=defaults, profile=profile, recorder=observe)
    try:
        await other.request('GET', f'{coverage_site}/catalog')
        assert seen[-1] == [saved]
    finally:
        await other.close()


async def test_cookie_paths_and_multiple_set_cookie_headers(coverage_site: str):
    profile = ProfileValues(cookies=(JarCookie('fixture_session', 'initial', '127.0.0.1'),))
    seen = []

    async def observe(exchange):
        seen.append([value for name, value in exchange['headers'] if name.lower() == 'cookie'])

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), profile=profile, recorder=observe)
    try:
        await client.request('GET', f'{coverage_site}/set-scoped')
        await client.request('GET', f'{coverage_site}/catalog', headers={'Cookie': 'extra=x; theme=old'})
        await client.request('GET', f'{coverage_site}/catalogue')
    finally:
        await client.close()

    assert seen == [
        ['fixture_session=initial'],
        ['extra=x; fixture_session=scoped; fixture_session=initial; theme=blue'],
        ['fixture_session=initial; theme=blue'],
    ]


def test_host_only_and_domain_cookies_keep_their_scope_across_rotation():
    jar = SessionCookies()
    jar.seed('app.test', 'private=one', ProfileValues(cookies=(JarCookie('shared', 'two', '.app.test'),)))
    sign = jar.for_request({})
    parent = httpx.Request('GET', 'https://app.test/')
    child = httpx.Request('GET', 'https://child.app.test/', headers={'Cookie': 'private=one'})
    assert sign(parent).headers['cookie'] == 'private=one; shared=two'
    assert sign(child).headers['cookie'] == 'shared=two'
    jar.extract_cookies(httpx.Response(200, request=parent, headers={'Set-Cookie': 'shared=three; Domain=app.test; Path=/'}))
    assert sign(child).headers['cookie'] == 'shared=three'
    jar.extract_cookies(httpx.Response(200, request=parent, headers={'Set-Cookie': 'shared=; Domain=.app.test; Path=/; Max-Age=0'}))
    assert 'cookie' not in sign(child).headers
    assert sign(parent).headers['cookie'] == 'private=one'


@pytest.mark.parametrize('host', ['localhost', '[::1]'])
def test_loopback_cookie_header_is_scoped_to_the_initial_host(host: str):
    jar = SessionCookies()
    jar.seed(urlsplit(f'http://{host}/').hostname, 'private=one', None)
    sign = jar.for_request({})
    assert sign(httpx.Request('GET', f'http://{host}/')).headers['cookie'] == 'private=one'
    assert 'cookie' not in sign(httpx.Request('GET', 'http://127.0.0.1/')).headers


def test_repeats_status_counts_and_auth_evidence_are_independent():
    tracker = RequestCoverage()
    page = 'http://site.test/resource?view=list'
    for status in (302, 302, None):
        tracker.observe('crawler', 'GET', page, status)
    tracker.observe('crawler', 'POST', page, 200)
    tracker.observe('signature', 'GET', page, 404)

    tracker.observe_crawler_response(page, 302, '', '/account', '')
    assert tracker.summary()['crawler_redirects_to_password_pages'] == 0
    tracker.observe_crawler_response('http://site.test/account', 200, 'text/html', '', '<!-- <form><input type=password></form> -->')
    assert tracker.summary()['crawler_redirects_to_password_pages'] == 0
    tracker.observe_crawler_response('http://site.test/account', 200, 'text/html', '', '<form><input type=password></form>')
    result = tracker.summary()
    assert result['crawler_redirects_to_password_pages'] == 1
    assert result['observed_requests'] == 5
    assert result['repeated_method_urls'] == 3
    assert result['http_statuses'] == {'302': 2, '200': 1, '404': 1, 'no_response': 1}
    assert result['by_stage']['signature'] == {'404': 1}


async def test_anonymous_session_control_counts_as_traffic_only():
    traffic = ScanTraffic(InMemoryEventBus(), 1)
    traffic.stage = 'crawler'
    traffic.exchange({'method': 'GET', 'url': 'http://site.test/private', 'response': {'status_code': 401}}, observe_auth=False)
    await traffic.close()

    metrics = traffic.coverage.summary()
    assert metrics['http_statuses'] == {'401': 1}
    assert metrics['crawler_auth_responses'] == 0


@pytest.mark.parametrize(('status', 'summary', 'expected'), [
    ('completed', {'crawler': {'pages_crawled': 7, 'endpoints': 0}, 'signature': {'signatures': 27, 'skipped': 1}}, 'insufficient_coverage'),
    ('completed', {'crawler': {'pages_crawled': 1, 'endpoints': 1}, 'signature': {'signatures': 2, 'errors': 1}}, 'partially_completed'),
    ('completed', {'crawler': {'pages_crawled': 1, 'endpoints': 1}, 'signature': {'signatures': 1}}, 'completed_no_findings'),
    ('failed', {'session_rejected': True}, 'authentication_required'),
    ('failed', {}, 'failed'),
    ('cancelled', {}, 'partially_completed'),
])
def test_outcomes_are_derived_for_current_and_historical_scans(status, summary, expected):
    config = {'engines': ['crawler', 'signature']}
    assert scan_coverage(status, config, summary, 0)['outcome'] == expected
