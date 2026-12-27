"""
Scans signed in with a session account: every request carries the
account's headers and the cookies of its jar that match the request; an
account the site refuses stops the scan and is marked expired; the
account must belong to the workspace and cannot be used on a remote worker.
"""

import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, List

import pytest

from fastapi.testclient import TestClient

from app.engines.session_watch import MAX_TRIES
from tests.annotations_support import seed_flows


TOKEN = 'Bearer scan-account-token-9876'

TERMINAL = {'completed', 'failed', 'cancelled'}


class Recording(BaseHTTPRequestHandler):
    """
    Records each request's Authorization and Cookie; answers 401 when the
    server is set to refuse.
    """

    def do_GET(self) -> None:
        self.server.seen.append((self.path, self.headers.get('Authorization'), self.headers.get('Cookie')))
        status = 401 if self.server.refuse else 200
        body = b'<html><body><a href="/next">next</a></body></html>'
        kind = 'text/html'

        if self.path in ('/api/me', '/api/orders'):
            status, kind = (200 if self.headers.get('Authorization') == TOKEN else 401), 'application/json'
            body = b'{"name": "Dana"}'

        self.send_response(status)
        self.send_header('Content-Type', kind)

        if kind == 'application/json' and self.headers.get('Origin'):
            self.send_header('Access-Control-Allow-Origin', self.headers['Origin'])
            self.send_header('Access-Control-Allow-Credentials', 'true')

        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def site() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), Recording)
    server.seen: List[tuple] = []
    server.refuse = False
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield server

    finally:
        server.shutdown()
        server.server_close()


def account(client: TestClient, ) -> dict:
    created = client.post('/api/v1/session-profiles', json={
        'name':    'Tester',
        'headers': [{'name': 'Authorization', 'value': TOKEN}],
        'cookies': [
            {'name': 'sid', 'value': 'abc123', 'domain': '127.0.0.1', 'host_only': True},
            {'name': 'other', 'value': 'nope', 'domain': 'elsewhere.test'},
        ],
    })

    assert created.status_code == 201, created.text

    return created.json()


def run(client: TestClient, workspace: dict, server: ThreadingHTTPServer, profile_id: int, engines: tuple = ('crawler',), access: bool = True, tags: tuple = ('xss',)) -> dict:
    known = client.get('/api/v1/targets').json()
    target = known[0] if known else client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    created = client.post('/api/v1/scans', json={
        'target_id': target['id'],
        'url':       f'http://127.0.0.1:{server.server_address[1]}/',
        'config':    {'engines': list(engines), 'signatures': {'tags': list(tags)}, 'http': {'session_profile_id': profile_id}, 'access': {'enabled': access}},
    })

    assert created.status_code == 202, created.text

    path = f'/api/v1/scans/{created.json()["id"]}'
    deadline = time.time() + 60

    while time.time() < deadline:
        scan = client.get(path).json()

        if scan['status'] in TERMINAL:
            return scan

        time.sleep(0.1)

    raise AssertionError('scan did not finish')


def test_every_request_signs_in_as_the_account(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    """
    The authorization sweep is off: it repeats requests signed out on purpose.
    So do the few that show what the session changes, once for each page.
    """

    profile = account(client)
    scan = run(client, workspace, site, profile['id'], access=False)

    assert scan['status'] == 'completed', scan.get('error_message')
    assert site.seen
    strangers = [path for path, auth, _cookie in site.seen if auth != TOKEN]

    assert len(strangers) == len(set(strangers)) <= MAX_TRIES < len(site.seen)
    assert all(cookie == ('sid=abc123' if auth == TOKEN else None) for _path, auth, cookie in site.seen)
    assert any(line['text'] == 'Signing in with the chosen session account' for line in scan['log'])


def test_a_refused_account_nobody_renews_stops_the_scan_and_is_marked_expired(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    profile = account(client)
    client.app.state.container.runner.session_wait = 0.2
    site.refuse = True

    scan = run(client, workspace, site, profile['id'], ['crawler', 'signature'])
    health = client.get(f'/api/v1/session-profiles/{profile["id"]}').json()

    assert scan['status'] == 'failed'
    assert 'not accepted' in scan['error_message']
    assert health['health'] == 'expired'


def test_a_signed_out_scan_says_what_asked_for_a_sign_in(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    site.refuse = True
    scan = run(client, workspace, site, None, ['crawler', 'signature'])

    assert scan['status'] == 'completed', scan.get('error_message')
    assert scan['result_summary']['needs_sign_in'] >= 1
    assert any(line['level'] == 'warn' and 'asked for a sign-in' in line['text'] for line in scan['log'])


def test_an_open_site_asks_for_no_sign_in(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    scan = run(client, workspace, site, None, ['crawler', 'signature'])

    assert 'needs_sign_in' not in scan['result_summary']


def test_an_api_the_user_opened_shows_that_the_session_works(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    """
    The pages of a token application are the same for everybody; only its
    API tells who is asking, so the scan learns from a captured request.
    """

    profile = account(client)

    assert run(client, workspace, site, profile['id'], access=False)['result_summary']['crawler'].get('session_unsure')

    place = {'scheme': 'http', 'host': '127.0.0.1', 'port': site.server_address[1], 'mime_type': 'application/json'}
    seed_flows(client, [
        {**place, 'path': '/api/me', 'request_headers': [['Authorization', TOKEN]]},
        {**place, 'path': '/api/logout', 'request_headers': [['Authorization', TOKEN]]},
        {**place, 'path': '/api/news', 'request_headers': []},
    ])
    site.seen.clear()
    summary = run(client, workspace, site, profile['id'], access=False)['result_summary']

    assert not summary['crawler'].get('session_unsure')
    assert not {path for path, _auth, _cookie in site.seen} & {'/api/logout', '/api/news'}


def test_the_cross_origin_policy_is_asked_at_the_api_the_user_opened(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    """
    One policy is one finding, however many addresses answer with it, and
    a second scan finds the same one.
    """

    profile = account(client)
    seed_flows(client, [{
        'scheme': 'http', 'host': '127.0.0.1', 'port': site.server_address[1], 'mime_type': 'application/json',
        'path': path, 'request_headers': [['Authorization', TOKEN]],
    } for path in ('/api/me', '/api/orders')])

    for _turn in range(2):
        run(client, workspace, site, profile['id'], ('signature',), access=False, tags=('cors',))

    found = client.get('/api/v1/findings').json()

    assert [(item['cwe_id'], item['affected_url'].split('/', 3)[3]) for item in found] == [('CWE-942', 'api/me')]
    assert len(client.get(f'/api/v1/findings/{found[0]["id"]}').json()['evidence']['matches']) == 2
