"""
An agent driving a real browser: it reads and clicks, stays in scope,
waits for the user before anything that changes data, is refused while the
user has taken over, and is stopped by the emergency stop. Accounts have
sessions of their own whose requests are labelled; a step becomes evidence
and injected code is proven to run (skipped without a browser).
"""

import threading
import time

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from app.core.agents.presets import FULL_ACCESS
from app.services.browser_drive import clipped
from tests.agent_support import issue_token
from tests.annotations_support import target
from tests.capture_support import start_proxy, stored_flows
from tests.payloads_support import events
from tests.test_agent_permissions import call
from tests.test_research_browser import API, headless  # noqa: F401


PAGE = '''<!doctype html><title>Shop</title><h1>Shop</h1><p id=who>%s</p>
<input aria-label="Name" id=n><button id=b>Load</button><button id=s>Save</button><a href="http://out.example/">Partner</a>
<form method=post action=/delete><input type=hidden name=csrf value=tok3n><button>Remove everything</button></form><p id=o></p>
<script>b.onclick=async()=>{o.textContent=await (await fetch('/api/items?q='+n.value)).text()};
s.onclick=async()=>{try{o.textContent=await (await fetch('/api/save',{method:'POST',body:'x'})).text()}catch(e){o.textContent='blocked'}}</script>'''


class Shop(BaseHTTPRequestHandler):
    posts: list = []

    def log_message(self, *_args) -> None:
        pass

    def answer(self, text: str, mime: str = 'text/html') -> None:
        data = text.encode()
        self.send_response(200)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parts = urlsplit(self.path)

        if parts.path == '/spa':
            self.answer("<title>App</title><script>fetch('/api/items?q=me', {headers: {Authorization: 'Bearer spa-token-1'}})</script>")

        elif parts.path == '/api/items':
            self.answer(f'items for {parse_qs(parts.query).get("q", [""])[0]}', 'text/plain')

        elif parts.path == '/echo':
            self.answer('<title>Echo</title>' + parse_qs(parts.query).get('q', [''])[0])

        else:
            self.answer(PAGE % (self.headers.get('Cookie') or self.headers.get('X-Account') or 'nobody'))

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        Shop.posts.append(self.path)
        self.answer(f'saved {self.path}', 'text/plain')


@contextmanager
def shop():
    server = ThreadingHTTPServer(('127.0.0.1', 0), Shop)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Shop.posts = []

    try:
        yield f'http://127.0.0.1:{server.server_address[1]}'

    finally:
        server.shutdown()
        server.server_close()


def ref(page: dict, name: str) -> str:
    return next(item['ref'] for item in page['elements'] if name in item['name'])


def test_a_long_note_is_cut_and_marked() -> None:
    assert clipped('short', 200) == 'short'
    assert len(clipped('x' * 900, 200)) == 200 and clipped('x' * 900, 200).endswith('…')


def test_an_agent_drives_the_browser(headless) -> None:  # noqa: F811
    client, _settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1', 'scope_enabled': True, 'scope_rules': {'in': ['127.0.0.1'], 'out': []}})
    token, _issued = issue_token(client, 'Driver', grants=FULL_ACCESS.to_json())
    client.put(f'{API}/agent-approvals/mode', json={'mode': 'ask'})
    base_url = f'{API}/browser'

    def tool(name: str, **values):
        return call(client, token, name, **values)

    with shop() as base:
        assert client.get(f'{API}/proxy/status').json()['running'] is False

        try:
            opened = tool('browser_open', url=base)

            assert opened.get('step', {}).get('status') == 'done', opened
            assert opened['page']['title'] == 'Shop' and 'tok3n' not in str(opened)
            assert opened['step']['requests'][0]['flow_id']
            assert tool('browser_open', url='http://out.example/')['error']['code'] == 'out_of_scope'

            filled = tool('browser_act', action='fill', ref=ref(opened['page'], 'Name'), value='tea')
            clicked = tool('browser_act', action='click', ref=ref(filled['page'], 'Load'))

            assert 'items for tea' in clicked['page']['text']
            assert any('/api/items?q=tea' in item['url'] and item['flow_id'] for item in clicked['step']['requests'])

            away = tool('browser_act', action='click', ref=ref(clicked['page'], 'Partner'))

            assert any(item.get('blocked') for item in away['step']['requests']), away

            page = tool('browser_open', url=base)['page']
            held = tool('browser_act', action='click', ref=ref(page, 'Save'))

            assert held['step']['status'] == 'held' and held['step']['requests'][0]['held'] and Shop.posts == []

            asked = tool('browser_act', action='click', ref=ref(held['page'], 'Save'), allow_changes=True)

            assert asked['error']['code'] == 'approval_required'
            assert client.post(f'{API}/agent-approvals/{asked["error"]["details"]["approval_id"]}/decision', json={'approve': True}).status_code == 200
            assert 'saved /api/save' in tool('browser_act', action='click', ref=ref(held['page'], 'Save'), allow_changes=True)['page']['text']

            page = tool('browser_read')

            assert tool('browser_act', action='click', ref=ref(page, 'Remove'))['error']['code'] == 'approval_required' and Shop.posts == ['/api/save']

            assert client.post(f'{base_url}/sessions/main/input', json={'kind': 'text', 'text': 'x'}).status_code == 409
            assert client.post(f'{base_url}/sessions/main/control', json={'holder': 'user'}).json()['holder'] == 'user'
            assert 'taken over' in tool('browser_act', action='reload')['error']['message']
            assert client.get(f'{base_url}/sessions/main/screen').content[:2] == b'\xff\xd8'
            assert client.post(f'{base_url}/sessions/main/input', json={'kind': 'click', 'x': 0.5, 'y': 0.5}).status_code == 204
            assert client.post(f'{base_url}/sessions/main/control', json={}).json()['holder'] is None

            finding = client.post(f'{API}/findings', json={
                'target_id': target(client, '127.0.0.1')['id'], 'title': 'Reflected script', 'affected_url': f"{base}/echo?q=%3Cscript%3Ealert('ph7')%3C/script%3E",
            }).json()
            proof = tool('browser_prove', finding_id=finding['id'])

            assert proof['proven'] and proof['step']['proof'] == 'ph7', proof

            linked = client.get(f'{API}/findings/{finding["id"]}/requests').json()

            assert linked and '/echo' in str(linked)

            steps = client.get(f'{base_url}/steps').json()

            assert steps[0]['picture'] and client.get(f'{base_url}/steps/{steps[0]["id"]}/picture').headers['content-type'] == 'image/jpeg'

            assert tool('browser_open', url=base)['step']['status'] == 'done'
            assert client.post(f'{API}/system/halt', json={}).json()['stopped']['browser'] == 1
            assert tool('browser_act', action='reload')['error']['message']
            assert client.post(f'{API}/system/resume').status_code == 200

        finally:
            client.delete(f'{API}/browser')


def test_a_refused_proof_starts_nothing(headless) -> None:  # noqa: F811
    client, _settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})

    finding = client.post(f'{API}/findings', json={
        'target_id': target(client, '127.0.0.1')['id'], 'title': 'Reflected script', 'affected_url': 'http://127.0.0.1:9/echo?q=1', 'affected_parameter': 'q', 'cwe_id': 'CWE-79',
    }).json()

    assert client.put(f'{API}/engagement', json={'active_testing': False}).status_code == 200

    refused = client.post(f'{API}/findings/{finding["id"]}/browser-proof')

    assert 'Active testing is turned off' in refused.text
    assert client.get(f'{API}/browser').json()['sessions'] == []


def test_accounts_have_sessions_of_their_own(headless) -> None:  # noqa: F811
    client, _settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})
    base_url = f'{API}/browser'

    with shop() as base:
        start_proxy(client)

        try:
            ana = client.post(f'{API}/session-profiles', json={'name': 'Ana', 'cookies': [{'name': 'sid', 'value': 'ana-1', 'domain': '127.0.0.1', 'host_only': True}]}).json()
            client.post(f'{API}/session-profiles', json={'name': 'Bob', 'headers': [{'name': 'X-Account', 'value': 'bob-2'}]})

            assert client.post(f'{base_url}/sessions', json={'profile_id': ana['id']}).json()['isolated']

            first = client.post(f'{base_url}/sessions/Ana/open', json={'url': base}).json()
            second = client.post(f'{base_url}/sessions/Bob/open', json={'url': base}).json()

            assert 'sid=ana-1' in first['page']['text'] and 'bob-2' in second['page']['text'], (first, second)

            labels = {flow.session_label for flow in stored_flows(client) if flow.path == '/'}

            assert {'Ana', 'Bob'} <= labels

            saved = client.post(f'{base_url}/sessions/Ana/account', json={'name': 'Ana again'})

            assert saved.status_code == 200 and saved.json()['cookies'][0]['name'] == 'sid', saved.text
            assert [item['name'] for item in client.get(f'{base_url}/sessions').json()['sessions']] == ['main', 'Ana', 'Bob']
            assert client.delete(f'{base_url}/sessions/Ana').status_code == 204
            assert client.delete(f'{base_url}/sessions/main').status_code == 409

        finally:
            client.delete(f'{API}/browser')


def test_the_live_view_hears_where_the_user_went(headless) -> None:  # noqa: F811
    """
    A page reached by a click inside it is announced, so the address the
    live view shows is the page on screen.
    """

    client, _settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})
    main = f'{API}/browser/sessions/main'

    def address() -> str:
        return client.get(f'{API}/browser/sessions').json()['sessions'][0]['url']

    with shop() as base:
        start_proxy(client)

        try:
            client.post(f'{API}/browser')
            client.post(f'{main}/control', json={'holder': 'user'})
            client.post(f'{main}/open', json={'url': f'{base}/echo?q=<a href=/next style=position:fixed;inset:0>Next</a>'})
            time.sleep(0.6)

            subscription = client.app.state.container.bus.subscribe()

            assert client.post(f'{main}/input', json={'kind': 'click', 'x': 0.5, 'y': 0.5}).status_code == 204
            deadline = time.monotonic() + 8

            while address() != f'{base}/next' and time.monotonic() < deadline:
                time.sleep(0.05)

            assert address() == f'{base}/next'
            time.sleep(0.6)

            heard = [event for event in events(client, subscription) if event['type'] == 'browser.updated']
            subscription.close()

            assert len(heard) == 1

        finally:
            client.delete(f'{API}/browser')


def test_a_token_sign_in_is_saved_too(headless) -> None:  # noqa: F811
    """
    An application that keeps its sign-in as a token has no cookie: the
    token comes from the requests of the page that is open, and never
    from those of another application in the same session.
    """

    client, _settings = headless
    client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})
    base_url = f'{API}/browser/sessions'

    with shop() as base, shop() as other:
        start_proxy(client)

        try:
            client.post(f'{API}/browser')
            client.post(base_url, json={'name': 'Guest 1'})
            client.post(f'{base_url}/Guest 1/open', json={'url': f'{base}/spa'})

            saved = client.post(f'{base_url}/Guest 1/account', json={'name': 'Ana'})

            assert saved.status_code == 200, saved.text
            assert [item['name'] for item in saved.json()['headers']] == ['Authorization'] and not saved.json()['cookies']

            profile = f'{API}/session-profiles/{saved.json()["id"]}'
            client.patch(profile, json={'headers': [{'name': 'Authorization', 'value': 'Bearer old'}, {'name': 'X-Team', 'value': 'red'}]})
            renewed = client.post(f'{base_url}/Guest 1/account', json={}).json()

            assert sorted(item['name'] for item in renewed['headers']) == ['Authorization', 'X-Team']

            client.post(f'{base_url}/Guest 1/open', json={'url': other})

            assert client.post(f'{base_url}/Guest 1/account', json={'name': 'Bob'}).status_code == 409

        finally:
            client.delete(f'{API}/browser')
