"""
Observations from recorded traffic: concrete problems are found, harmless
ones left out, grouped by host, recorded once as a finding with their
requests; tokens signed with a well-known secret are recognised offline.
"""

import base64
import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from app.core.passive.checks import Exchange, observe
from app.core.passive.tokens import masked, signing_secret, tokens_in
from app.models import FlowSource
from app.services import observation_service
from tests.annotations_support import seed_flows, target


def token(secret: str, alg: str = 'HS256', **claims) -> str:
    parts = [base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b'=').decode() for part in ({'alg': alg, 'typ': 'JWT'}, {'sub': '7', **claims})]
    signed = '.'.join(parts)
    signature = '' if alg == 'none' else base64.urlsafe_b64encode(hmac.new(secret.encode(), signed.encode(), hashlib.sha256).digest()).rstrip(b'=').decode()

    return f'{signed}.{signature}'


def kinds(url='https://shop.test/a', status=200, request=(), response=(), body='', mime='text/html') -> dict:
    return dict(observe(Exchange(url, status, request, response, body, mime)))


def test_concrete_problems_are_seen() -> None:
    assert 'trace' in kinds(status=500, body='Traceback (most recent call last):\n  File "/srv/app.py"')
    assert 'trace' in kinds(body='<b>Warning</b>: include(x.php) in <b>/var/www/a.php</b> on line <b>3</b>')
    assert 'listing' in kinds(body='<title>Index of /backup</title>')
    assert kinds(response=[('Set-Cookie', 'theme=dark'), ('Set-Cookie', 'PHPSESSID=1; Path=/')])['session-cookie'] == 'PHPSESSID has no HttpOnly and no Secure'
    assert 'mixed' in kinds(body='<script src="http://cdn.test/a.js"></script>')
    assert 'csp' in kinds(response=[('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'")])
    assert 'hsts' in kinds(response=[('Strict-Transport-Security', 'max-age=300')])
    assert 'serialized' in kinds(request=[('Cookie', 'state=rO0ABXNyABFqYXZhLnV0aWw')])
    assert 'token-none' in kinds(request=[('Authorization', f'Bearer {token("", "none")}')])
    assert 'login-http' in kinds(url='http://shop.test/login', body='<input type="password">')
    assert kinds(body='see 10.0.3.7 for details')['private-ip'] == '10.0.3.7'
    assert 'source-map' in kinds(mime='application/javascript', body='x()\n//# sourceMappingURL=app.js.map')


def test_harmless_answers_stay_quiet() -> None:
    assert kinds(response=[('Set-Cookie', 'theme=dark'), ('Set-Cookie', 'sid=; Max-Age=0')], body='<p>Version 10.0.1 of 2024</p>') == {}
    assert kinds(url='http://127.0.0.1:8000/', body='<input type="password">') == {}
    assert kinds(url='http://192.168.1.5/', body='Welcome to 192.168.1.5') == {}
    assert kinds(response=[('Content-Security-Policy', "script-src 'nonce-a' 'unsafe-inline'"), ('Strict-Transport-Security', 'max-age=31536000')]) == {}
    assert kinds(mime='application/javascript', body='throw "at foo (/x/y.js:1:2)"') == {}


def test_a_reflected_cross_origin_with_credentials_is_found() -> None:
    reflected = [('Access-Control-Allow-Origin', 'https://evil.test'), ('Access-Control-Allow-Credentials', 'true')]
    sent = [('Origin', 'https://evil.test')]

    # The server echoes a cross-site Origin back and allows credentials.
    assert 'cors' in kinds(url='https://shop.test/api', request=sent, response=reflected)
    # The null origin case still fires.
    assert 'cors' in kinds(response=[('Access-Control-Allow-Origin', 'null'), ('Access-Control-Allow-Credentials', 'true')])


def test_cors_that_is_not_a_hole_stays_quiet() -> None:
    allow = [('Access-Control-Allow-Origin', 'https://shop.test'), ('Access-Control-Allow-Credentials', 'true')]

    # Reflecting the site's own origin is not cross-site.
    assert 'cors' not in kinds(url='https://shop.test/api', request=[('Origin', 'https://shop.test')], response=allow)
    # A cross-site origin without credentials is allowed to read public data.
    assert 'cors' not in kinds(url='https://shop.test/api', request=[('Origin', 'https://evil.test')], response=[('Access-Control-Allow-Origin', 'https://evil.test')])
    # A fixed allow-list entry that does not match the caller is not a reflection.
    assert 'cors' not in kinds(url='https://shop.test/api', request=[('Origin', 'https://evil.test')], response=[('Access-Control-Allow-Origin', 'https://partner.test'), ('Access-Control-Allow-Credentials', 'true')])


def test_weak_signing_secrets_are_found_offline() -> None:
    weak = token('secret123')

    assert tokens_in(f'Bearer {weak}') == [weak]
    assert signing_secret(weak, ['a', 'secret123']) == 'secret123' and signing_secret(token('L0ng-and-random'), ['secret']) is None
    assert signing_secret(token(''), []) == '' and masked('secret123') == 's•••••••3' and masked('') == '(empty)'


def test_observations_are_grouped_and_recorded_once(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Shop', 'target_domain': 'app.test'})
    base = '/api/v1/observations'
    row = {'scheme': 'https', 'port': 443, 'host': 'app.test', 'in_scope': True, 'status_code': 200, 'response_headers': [['Set-Cookie', 'sid=1'], ['Content-Type', 'text/html']]}
    ids = seed_flows(client, [
        {**row, 'path': '/a', 'request_headers': [['Authorization', f'Bearer {token("secret")}']]},
        {**row, 'path': '/b'},
        {**row, 'path': '/c', 'in_scope': False, 'host': 'other.test'},
    ])
    listed = client.get(base).json()

    assert listed['read'] == 2 and listed['tokens'] == [ids[0]], listed
    assert [(item['kind'], item['host'], item['count']) for item in listed['items']] == [('session-cookie', 'app.test', 2)]

    created = client.post(f'{base}/finding', json={'kind': 'session-cookie', 'host': 'app.test'})

    assert created.status_code == 201, created.text

    again = client.post(f'{base}/finding', json={'kind': 'session-cookie', 'host': 'app.test'}).json()

    assert again['finding_id'] == created.json()['finding_id'] == client.get(base).json()['items'][0]['finding_id']
    assert len(client.get(f'/api/v1/findings/{again["finding_id"]}/requests').json()) == 2
    assert client.post(f'{base}/finding', json={'kind': 'trace', 'host': 'app.test'}).status_code == 404

    checked = client.post(f'{base}/tokens', json={'flow_id': ids[0]}).json()

    assert checked['tokens'][0]['weak_secret'] == 's••••t' and checked['tokens'][0]['claims'] == ['sub'] and len(checked['tokens'][0]['problems']) == 2


def test_what_a_scan_recorded_is_not_suggested_again(client: TestClient) -> None:
    client.patch('/api/v1/workspace', json={'name': 'Shop', 'target_domain': 'app.test'})

    seed_flows(client, [{
        'scheme': 'https', 'port': 443, 'host': 'app.test', 'in_scope': True, 'path': '/a', 'status_code': 500,
        'response_headers': [['Content-Type', 'text/html']], 'response_body': b'Traceback (most recent call last):\n  File "/srv/app.py"',
    }])

    suggested = lambda: next(item for item in client.get('/api/v1/observations').json()['items'] if item['kind'] == 'trace')['finding_id']
    target_id = target(client, 'app.test')['id']
    finding = lambda address: client.post('/api/v1/findings', json={'target_id': target_id, 'title': 'Detailed error message', 'severity': 'medium', 'cwe_id': 'CWE-209', 'affected_url': address}).json()['id']

    finding('https://app.test:8443/a')

    assert suggested() is None

    recorded = finding('https://app.test/a')

    assert suggested() == recorded


def test_a_scan_does_not_push_the_users_traffic_out(client: TestClient, monkeypatch) -> None:
    """
    A scan sends thousands of requests; what the user's own browsing showed
    stays listed, and the scan's requests fill the room that is left.
    """

    monkeypatch.setattr(observation_service, 'READ', 3)
    client.patch('/api/v1/workspace', json={'name': 'Shop', 'target_domain': 'app.test'})
    ids = seed_flows(client, [
        {'path': '/mine', 'source': FlowSource.PROXY, 'request_headers': [['Authorization', f'Bearer {token("secret")}']]},
        *({'path': f'/scan/{number}', 'source': FlowSource.SCAN} for number in range(5)),
    ])
    listed = client.get('/api/v1/observations').json()

    assert listed['read'] == 3 and listed['tokens'] == [ids[0]]
