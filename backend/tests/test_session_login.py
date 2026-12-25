"""
Login recipes: drafted from a captured login (credentials lifted into
the profile's encrypted secrets and referenced), run through the replay
tool with credentials scrubbed from history, extracted values building
the profile's headers, cookies kept in the jar, failures stopping with
the reason, scheduled refresh pausing after a failure, and agents
refused. The pure helpers are checked on their own.
"""

import json

from datetime import datetime, timedelta, timezone

from aiohttp import web
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.core.sessions.login import Extraction, draft_step, extract, render_body, render_url, scrub_flow, set_cookies, to_references
from app.models import ProxyFlow, SessionProfile
from app.services.session_refresh import refresh_due
from tests.agent_support import bearer, default_token
from tests.scan_lab import Lab, serving
from tests.test_session_profiles import stored_secrets


PASSWORD = 'Sup3r-Secret!pw'


async def app_handler(lab: Lab, request: web.Request) -> web.Response:
    lab.requests.append(f'{request.method} {request.path}')

    if request.path == '/login' and request.method == 'POST':
        form = await request.post()

        if form.get('username') == 'alice' and form.get('password') == PASSWORD:
            response = web.json_response({'data': {'token': 'tok-0123456789'}})
            response.headers['Set-Cookie'] = 'sid=s-42; Path=/; HttpOnly'

            return response

        return web.json_response({'error': 'bad credentials'}, status=401)

    if request.path == '/me':
        ok = request.headers.get('Authorization') == 'Bearer tok-0123456789' and 'sid=s-42' in request.headers.get('Cookie', '')

        return web.json_response({'me': 'alice'} if ok else {'error': 'no'}, status=200 if ok else 401)

    return web.Response(text='ok')


def profiles() -> str:
    return '/api/v1/session-profiles'


def flows(client: TestClient, ) -> list:
    async def load() -> list:
        async with client.app.state.container.session_factory() as session:
            return list((await session.execute(select(ProxyFlow).order_by(ProxyFlow.id))).scalars())

    return client.portal.call(load)


def test_a_drafted_recipe_signs_in_without_recording_credentials(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='login'), app_handler) as lab:
        captured = client.post('/api/v1/replay', json={
            'method':  'POST',
            'url':     f'{lab.url}/login',
            'headers': [['Content-Type', 'application/x-www-form-urlencoded'], ['Cookie', 'old=1']],
            'body':    f'username=alice&password={PASSWORD.replace("!", "%21")}',
        }).json()

        profile = client.post(profiles(), json={'name': 'Alice', 'check': {'url': f'{lab.url}/me'}}).json()
        url = f'{profiles()}/{profile["id"]}/login'

        drafted = client.post(f'{url}/draft', json={'flow_ids': [captured['id']]})

        assert drafted.status_code == 200, drafted.text
        body = drafted.json()
        step = body['recipe']['steps'][0]

        assert sorted(item['name'] for item in body['secrets']) == ['password', 'username']
        assert '{{password}}' in step['body'] and PASSWORD not in json.dumps(body) and 'Sup3r' not in json.dumps(body)
        assert [pair[0] for pair in step['headers']] == ['Content-Type']
        assert PASSWORD not in stored_secrets(client, profile['id'])

        recipe = {**body['recipe'], 'steps': [{**step, 'expect_status': 200, 'extract': [{'name': 'token', 'source': 'json', 'expr': 'data.token'}]}], 'apply': [{'name': 'Authorization', 'template': 'Bearer {{token}}'}]}
        saved = client.put(url, json={'recipe': recipe, 'secrets': [{'name': 'username'}, {'name': 'password'}]}).json()

        assert saved['unresolved'] == [] and saved['secrets'][1]['hint'] in ('', PASSWORD[-4:])

        before = len(flows(client))
        run = client.post(f'{url}/run')

        assert run.status_code == 200, run.text
        result = run.json()

        assert result['ok'] is True and result['steps'][0]['extracted'] == ['token'] and result['steps'][0]['status'] == 200
        assert result['profile']['health'] == 'healthy'
        assert [item['name'] for item in result['profile']['headers']] == ['Authorization']
        assert [item['name'] for item in result['profile']['cookies']] == ['sid']

        recorded = flows(client)[before:]

        assert len(recorded) == 1 and b'{{password}}' in recorded[0].request_body and PASSWORD.encode() not in recorded[0].request_body
        assert 'Sup3r' not in json.dumps(recorded[0].request_headers)

        checked = client.post(f'{profiles()}/{profile["id"]}/check').json()

        assert checked['health'] == 'healthy'

        client.put(url, json={'recipe': recipe, 'secrets': [{'name': 'username'}, {'name': 'password', 'value': 'wrong-password'}]})
        failed = client.post(f'{url}/run').json()

        assert failed['ok'] is False and 'expected 200' in failed['steps'][0]['error'] and failed['profile']['health'] == 'failing'


def test_secret_values_written_in_a_recipe_become_references(client: TestClient, workspace: dict) -> None:
    profile = client.post(profiles(), json={'name': 'Bob'}).json()
    url = f'{profiles()}/{profile["id"]}/login'
    recipe = {'steps': [{'url': 'http://127.0.0.1/login', 'body': f'{{"user":"bob","pass":"{PASSWORD}"}}', 'headers': [['X-Key', PASSWORD]]}], 'apply': [{'name': 'X-Session', 'template': '{{session}}'}]}

    saved = client.put(url, json={'recipe': recipe, 'secrets': [{'name': 'pass', 'value': PASSWORD}]}).json()

    assert PASSWORD not in json.dumps(saved)
    assert saved['recipe']['steps'][0]['headers'] == [['X-Key', '{{pass}}']]
    assert saved['unresolved'] == ['session']
    assert client.post(f'{url}/run').json()['ok'] is False


def test_scheduled_refresh_runs_due_recipes_and_pauses_on_failure(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='login'), app_handler) as lab:
        profile = client.post(profiles(), json={'name': 'Carol'}).json()
        url = f'{profiles()}/{profile["id"]}/login'
        recipe = {'steps': [{'url': f'{lab.url}/login', 'headers': [['Content-Type', 'application/x-www-form-urlencoded']], 'body': 'username={{username}}&password={{password}}', 'expect_status': 200}], 'refresh_minutes': 5}

        client.put(url, json={'recipe': recipe, 'secrets': [{'name': 'username', 'value': 'alice'}, {'name': 'password', 'value': PASSWORD}]})
        container = client.app.state.container

        def run_due() -> int:
            return client.portal.call(refresh_due, container.session_factory, container.bus, container.settings)

        assert run_due() == 0

        assert client.post(f'{url}/run').json()['ok'] is True

        def age(minutes: int) -> None:
            async def go() -> None:
                async with container.session_factory() as session:
                    await session.execute(update(SessionProfile).where(SessionProfile.id == profile['id']).values(login_ran_at=datetime.now(timezone.utc) - timedelta(minutes=minutes)))
                    await session.commit()

            client.portal.call(go)

        age(6)
        assert run_due() == 1
        assert run_due() == 0

        client.put(url, json={'recipe': recipe, 'secrets': [{'name': 'username'}, {'name': 'password', 'value': 'wrong-password'}]})
        age(6)
        assert run_due() == 1

        after = client.get(url).json()

        assert after['login_ran_at'] is None
        assert run_due() == 0


def test_agents_cannot_save_draft_or_run_recipes(client: TestClient, workspace: dict) -> None:
    profile = client.post(profiles(), json={'name': 'Dave'}).json()
    url = f'{profiles()}/{profile["id"]}/login'
    headers = bearer(default_token(client))

    assert client.put(url, json={'recipe': None, 'secrets': []}, headers=headers).status_code == 403
    assert client.post(f'{url}/draft', json={'flow_ids': [1]}, headers=headers).status_code == 403
    assert client.post(f'{url}/run', headers=headers).status_code == 403


def test_helpers_reference_scrub_extract_and_draft() -> None:
    secrets = {'password': PASSWORD}

    assert to_references(f'a={PASSWORD}&b=%s' % PASSWORD.replace('!', '%21'), secrets) == 'a={{password}}&b={{password}}'

    scrubbed = scrub_flow({'path': '/x', 'query': None, 'request_headers': [['X', PASSWORD]], 'response_headers': [], 'request_body': PASSWORD.encode(), 'response_body': None}, secrets)

    assert scrubbed['request_headers'] == [['X', '{{password}}']] and scrubbed['request_body'] == b'{{password}}'

    jar = set_cookies([('Set-Cookie', 'a=1; Domain=.example.test; Path=/app'), ('Set-Cookie', 'b=2'), ('Set-Cookie', 'c=; Max-Age=0')], 'www.example.test')

    assert [(cookie.name, cookie.domain, cookie.path, cookie.host_only) for cookie in jar] == [('a', 'example.test', '/app', False), ('b', 'www.example.test', '/', True)]
    assert extract(Extraction('t', 'json', 'items.1.v'), [], '{"items": [{"v": 1}, {"v": "x"}]}') == 'x'
    assert extract(Extraction('t', 'regex', r'csrf" value="([^"]+)'), [], '<input name="csrf" value="abc123">') == 'abc123'
    assert extract(Extraction('t', 'header', 'x-token'), [('X-Token', 'h1')], '') == 'h1'

    lifted: dict = {}
    step = draft_step('post', 'https://app.test/api/login', [('Content-Type', 'application/json'), ('Authorization', 'Basic YWxpY2U6cHc='), ('Cookie', 'x=1')], '{"email": "a@b.test", "password": "pw-123456", "remember": true}', lifted)

    assert lifted == {'authorization': 'Basic YWxpY2U6cHc=', 'email': 'a@b.test', 'password': 'pw-123456'}
    assert json.loads(step['body']) == {'email': '{{email}}', 'password': '{{password}}', 'remember': True}
    assert step['headers'] == [['Content-Type', 'application/json'], ['Authorization', '{{authorization}}']]



def test_values_are_written_the_way_the_request_carries_them() -> None:
    values = {'password': 'p&s+ "x"', 'back': '/authorize?a=1&b=2', 'state': 'a%2Bb'}

    assert render_body('u=a&p={{password}}', 'application/x-www-form-urlencoded', values) == 'u=a&p=p%26s%2B+%22x%22'
    assert json.loads(render_body('{"p": "{{password}}"}', 'application/json', values)) == {'p': 'p&s+ "x"'}
    assert render_body('{{password}}', 'application/x-www-form-urlencoded', values) == 'p&s+ "x"'
    assert render_url('https://a.test{{back}}', values) == 'https://a.test/authorize?a=1&b=2'
    assert render_url('https://a.test/x?next={{back}}&s={{state}}', values) == 'https://a.test/x?next=/authorize?a=1%26b=2&s=a%2Bb'
    assert extract(Extraction('b', 'regex', 'value="([^"]+)"'), [('Content-Type', 'text/html')], '<input value="/a?x=1&amp;copy=2&#39;">') == "/a?x=1&copy=2'"


async def sso_handler(lab: Lab, request: web.Request) -> web.Response:
    state = f'state-{len(lab.requests)}'
    lab.requests.append(request.path)

    if request.path == '/login':
        response = web.Response(status=302, headers={'Location': f'http://{request.host}/authorize?app=shop&state={state}'})
        response.set_cookie('st', state)

        return response

    if request.path == '/authorize':
        return web.Response(content_type='text/html', text=f'<form><input value="/authorize?app=shop&amp;state={request.query["state"]}" type=hidden name=back><input name=password></form>')

    if request.path == '/signin':
        form = await request.post()
        state = form['back'].partition('state=')[2]

        return web.Response(status=302 if form['back'].startswith('/authorize?app=shop&state=') else 400, headers={'Location': f'/callback?code=code-{len(lab.requests)}&state={state}'})

    fresh = request.query.get('state') == request.cookies.get('st') and request.query.get('code') == f'code-{len(lab.requests) - 1}'

    return web.json_response({'ok': fresh}, status=200 if fresh else 400)


def test_a_drafted_sign_in_through_another_service_can_be_repeated(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='sso'), sso_handler) as lab:
        send = lambda method, path, headers=(), body=None: client.post('/api/v1/replay', json={'method': method, 'url': f'{lab.url}{path}', 'headers': list(headers), 'body': body}).json()
        location = lambda flow: next(value for name, value in flow['response_headers'] if name == 'Location')

        start = send('GET', '/login')
        form = send('GET', location(start).removeprefix(lab.url))
        signed = send('POST', '/signin', [['Content-Type', 'application/x-www-form-urlencoded']], f'back=%2Fauthorize%3Fapp%3Dshop%26state%3Dstate-0&password={PASSWORD.replace("!", "%21")}')
        done = send('GET', location(signed), [['Cookie', 'st=state-0']])

        assert done['status_code'] == 200, done

        profile = client.post(profiles(), json={'name': 'Erin'}).json()
        url = f'{profiles()}/{profile["id"]}/login'
        steps = client.post(f'{url}/draft', json={'flow_ids': [flow['id'] for flow in (start, form, signed, done)]}).json()['recipe']['steps']

        assert steps[1]['url'] == '{{redirect}}' and steps[3]['url'] == f'{lab.url}{{{{redirect_2}}}}'
        assert steps[1]['extract'][0]['name'] == 'back' and 'state-0' not in json.dumps(steps)

        run = client.post(f'{url}/run').json()

        assert run['ok'] is True and run['steps'][-1]['status'] == 200, run
