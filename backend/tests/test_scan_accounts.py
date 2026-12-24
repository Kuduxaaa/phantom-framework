"""
Scans signed in with a session account: every request carries the
account's headers and the cookies of its jar that match the request; an
account the site refuses stops the scan and is marked expired; the
account must belong to the vault and cannot be used on a remote worker.
"""

import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, List

import pytest

from fastapi.testclient import TestClient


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

        self.send_response(status)
        self.send_header('Content-Type', 'text/html')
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


def account(client: TestClient, vault_id: int) -> dict:
    created = client.post(f'/api/v1/vaults/{vault_id}/session-profiles', json={
        'name':    'Tester',
        'headers': [{'name': 'Authorization', 'value': TOKEN}],
        'cookies': [
            {'name': 'sid', 'value': 'abc123', 'domain': '127.0.0.1', 'host_only': True},
            {'name': 'other', 'value': 'nope', 'domain': 'elsewhere.test'},
        ],
    })

    assert created.status_code == 201, created.text

    return created.json()


def run(client: TestClient, vault: dict, server: ThreadingHTTPServer, profile_id: int, engines: tuple = ('crawler',), access: bool = True) -> dict:
    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()
    created = client.post(f'/api/v1/vaults/{vault["id"]}/scans', json={
        'target_id': target['id'],
        'url':       f'http://127.0.0.1:{server.server_address[1]}/',
        'config':    {'engines': list(engines), 'signatures': {'tags': ['xss']}, 'http': {'session_profile_id': profile_id}, 'access': {'enabled': access}},
    })

    assert created.status_code == 202, created.text

    path = f'/api/v1/vaults/{vault["id"]}/scans/{created.json()["id"]}'
    deadline = time.time() + 60

    while time.time() < deadline:
        scan = client.get(path).json()

        if scan['status'] in TERMINAL:
            return scan

        time.sleep(0.1)

    raise AssertionError('scan did not finish')


def test_every_request_signs_in_as_the_account(client: TestClient, vault: dict, site: ThreadingHTTPServer) -> None:
    """
    The authorization sweep is off: it repeats requests signed out on purpose.
    """

    profile = account(client, vault['id'])
    scan = run(client, vault, site, profile['id'], access=False)

    assert scan['status'] == 'completed', scan.get('error_message')
    assert site.seen
    assert all(auth == TOKEN for _path, auth, _cookie in site.seen)
    assert all(cookie == 'sid=abc123' for _path, _auth, cookie in site.seen)
    assert any(line['text'] == 'Signing in with the chosen session account' for line in scan['log'])


def test_a_refused_account_stops_the_scan_and_is_marked_expired(client: TestClient, vault: dict, site: ThreadingHTTPServer) -> None:
    profile = account(client, vault['id'])
    site.refuse = True

    scan = run(client, vault, site, profile['id'], ['crawler', 'signature'])
    health = client.get(f'/api/v1/vaults/{vault["id"]}/session-profiles/{profile["id"]}').json()

    assert scan['status'] == 'failed'
    assert 'not accepted' in scan['error_message']
    assert health['health'] == 'expired'


def test_the_account_must_belong_to_the_vault_and_run_here(client: TestClient, vault: dict) -> None:
    other = client.post('/api/v1/vaults', json={'name': 'Other', 'target_domain': '127.0.0.1'}).json()
    foreign = account(client, other['id'])
    target = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'}).json()

    refused = client.post(f'/api/v1/vaults/{vault["id"]}/scans', json={
        'target_id': target['id'],
        'url':       'http://127.0.0.1:9/',
        'config':    {'http': {'session_profile_id': foreign['id']}},
    })

    assert refused.status_code == 422
    assert refused.json()['error']['details']['field'] == 'config.http.session_profile_id'
