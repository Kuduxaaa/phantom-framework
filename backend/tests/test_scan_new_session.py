"""
A scan whose session ends does not fail: it pauses, says why, and goes on
from the same place once the user gives it another cookie. A cookie can
also be changed while the scan is signed in.
"""

import time

from typing import Any

import pytest

from aiohttp import web
from fastapi.testclient import TestClient

from app.engines import session_watch
from tests.annotations_support import target
from tests.scan_lab import Lab, serving


class Shop(Lab):
    """
    Lets in whoever sends the `valid` cookie; strangers are redirected,
    or refused with a 401 in the mode of that name. The session ends by
    itself after `lasts` signed-in requests. Each answer takes `pace`
    seconds, for a stage that must outlast a check on a busy machine.
    """

    valid = 'old'
    lasts = 10_000
    pace = 0.0


def answer(lab: Shop, request: web.Request) -> web.Response:
    time.sleep(lab.pace)
    signed = request.cookies.get('s') == lab.valid and lab.lasts > 0
    lab.requests.append(f'{request.cookies.get("s")} {"in" if signed else "out"} {request.path}')

    if request.path == '/login':
        return web.Response(text='<p>sign in please</p>', content_type='text/html')

    if not signed:
        if lab.mode == '401':
            return web.Response(status=401, text='no')

        raise web.HTTPFound('/login')

    lab.lasts -= 1
    links = ''.join(f'<a href="/p{n}?id=1">p</a>' for n in range(40))

    return web.Response(text=f'<p>hello Bee</p>{links}', content_type='text/html')


def start(client: TestClient, lab: Shop, engines: list, headers: dict) -> str:
    made = client.post('/api/v1/scans', json={
        'target_id': target(client, '127.0.0.1')['id'], 'url': f'{lab.url}/',
        'config': {'engines': engines, 'crawl': {'browser': False, 'api_metadata': False, 'menus': False}, 'http': {'headers': headers}, 'access': {'enabled': False}},
    })

    assert made.status_code == 202, made.text

    return f'/api/v1/scans/{made.json()["id"]}'


def until(client: TestClient, path: str, *statuses: str) -> Any:
    deadline = time.time() + 40

    while time.time() < deadline:
        scan = client.get(path).json()

        if scan['status'] in statuses:
            return scan

        time.sleep(0.05)

    raise AssertionError(f'{scan["status"]}: {scan["log"][-5:]}')


def notified(client: TestClient, kind: str) -> bool:
    """
    Whether a notification of a kind arrives; it is stored just after the
    scan pauses.
    """

    deadline = time.time() + 10

    while time.time() < deadline:
        if any(item['kind'] == kind for item in client.get('/api/v1/notifications').json()):
            return True

        time.sleep(0.05)

    return False


@pytest.mark.parametrize('mode', ['redirect', '401'])
def test_a_scan_that_lost_its_session_goes_on_with_a_new_cookie(client: TestClient, workspace: dict, mode: str) -> None:
    with serving(Shop(mode=mode), answer) as lab:
        lab.lasts = 12
        path = start(client, lab, ['crawler'], {'Cookie': 's=old', 'X-Team': 'red'})
        waiting = until(client, path, 'paused', 'completed', 'failed')

        assert waiting['status'] == 'paused', waiting['error_message']
        assert waiting['result_summary']['session_lost']
        assert notified(client, 'scan_session')

        assert client.put(f'{path}/session', json={'headers': {'Cookie': 's=wrong'}}).status_code == 200
        time.sleep(0.3)
        assert 'stranger' in until(client, path, 'paused')['result_summary']['session_lost']

        lab.valid, lab.lasts = 'new', 10_000
        changed = client.put(f'{path}/session', json={'headers': {'cookie': 's=new'}})

        assert changed.status_code == 200 and changed.json()['status'] == 'running'
        assert 'session_lost' not in changed.json()['result_summary']

        done = until(client, path, 'completed', 'failed')

    assert done['status'] == 'completed', done['error_message']
    assert done['config']['http']['headers'] == {'cookie': 's=new', 'X-Team': 'red'}
    assert {line.split()[-1] for line in lab.requests if ' in ' in line} >= {f'/p{n}' for n in range(20, 40)}
    assert client.put(f'{path}/session', json={'headers': {'Cookie': 's=x'}}).status_code == 409


def test_a_long_stage_notices_the_lost_session_and_nobody_answering_ends_it(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_watch, 'CHECK_EVERY', 0.1)
    client.app.state.container.runner.session_wait = 0.5

    with serving(Shop(mode='redirect'), answer) as lab:
        lab.lasts, lab.pace = 110, 0.005
        done = until(client, start(client, lab, ['crawler', 'injection'], {'Cookie': 's=old'}), 'completed', 'failed')
        sent = len(lab.requests)

    assert done['status'] == 'failed' and 'the session of this scan ended during the stage' in done['error_message']
    assert done['result_summary']['session_rejected'] is True and sent < 400


def test_the_cookie_of_a_healthy_scan_can_be_changed(client: TestClient, workspace: dict) -> None:
    with serving(Shop(mode='redirect'), answer) as lab:
        path = start(client, lab, ['crawler', 'reflection'], {'Cookie': 's=old'})
        until(client, path, 'running')

        while len(lab.requests) < 8:
            time.sleep(0.02)

        client.post(f'{path}/pause')
        lab.valid = 'new'
        changed = client.put(f'{path}/session', json={'headers': {'Cookie': 's=new'}})

        assert changed.json()['status'] == 'paused'
        client.post(f'{path}/resume')
        done = until(client, path, 'completed', 'failed', 'paused')

    assert done['status'] == 'completed', done
    assert any(line.startswith('new in') for line in lab.requests)
