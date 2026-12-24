"""
Evidence from the research browser, against a DevTools endpoint that
answers like Chrome's: open tabs are listed with the workspace's captured
traffic for them; a screenshot lands in the workspace's files and, given a
finding, is attached to it with the tab's captured request linked; a
closed browser, a closed tab and agent tokens are refused.
"""

import asyncio
import base64
import threading

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List

import httpx

from aiohttp import web
from fastapi.testclient import TestClient

from app.config import Settings
from app.runtime.browser import BrowserSession
from tests.agent_support import bearer, default_token
from tests.annotations_support import finding, target
from tests.capture_support import start_proxy, stored_flows
from tests.conftest import free_port
from tests.test_proxy_intercept import wait_until
from tests.test_proxy_protocols import stream_server


API = '/api/v1'

PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 64


class Running:
    """
    Stands in for the browser process: always running.
    """

    pid = 4242

    def poll(self):
        return None

    def terminate(self) -> None:
        pass

    def wait(self, timeout=None) -> int:
        return 0


@contextmanager
def devtools(pages: List[dict]) -> Iterator[int]:
    """
    A DevTools endpoint on loopback serving `pages` and screenshots.
    """

    port = free_port()
    ready = threading.Event()
    loop = asyncio.new_event_loop()

    async def targets(_: web.Request) -> web.Response:
        return web.json_response([{**page, 'type': 'page', 'webSocketDebuggerUrl': f'ws://127.0.0.1:{port}/devtools/page/{page["id"]}'} for page in pages] + [{'id': 'sw', 'type': 'service_worker', 'url': 'x'}])

    async def socket(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        async for message in ws:
            command = message.json()
            await ws.send_json({'method': 'Page.frameNavigated', 'params': {}})
            await ws.send_json({'id': command['id'], 'result': {'data': base64.b64encode(PNG).decode()}})

        return ws

    app = web.Application()
    app.router.add_get('/json/list', targets)
    app.router.add_get('/devtools/page/{id}', socket)
    runner = web.AppRunner(app)

    def serve() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(runner.setup())
        loop.run_until_complete(web.TCPSite(runner, '127.0.0.1', port).start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        yield port
    finally:
        asyncio.run_coroutine_threadsafe(runner.cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


def opened(client: TestClient, port: int, tmp_path: Path) -> None:
    runtime = client.app.state.container.browser
    runtime._session = BrowserSession(Running(), port, tmp_path, 'chrome', datetime.now(timezone.utc))


def test_tabs_and_screenshots_become_linked_evidence(client: TestClient, workspace: dict, settings: Settings, tmp_path: Path) -> None:
    with stream_server() as base:
        start_proxy(client)

        with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=10, trust_env=False) as browser:
            assert browser.get(f'{base}/page').status_code == 200

        flow = wait_until(lambda: next((row for row in stored_flows(client) if row.path == '/page'), None))
        pages = [{'id': 'T1', 'url': f'{base}/page', 'title': 'Lab page'}, {'id': 'T2', 'url': 'about:blank', 'title': ''}]

        assert client.get(f'{API}/browser/pages').status_code == 409

        with devtools(pages) as port:
            opened(client, port, tmp_path)

            listed = client.get(f'{API}/browser/pages').json()

            assert [page['id'] for page in listed] == ['T1', 'T2']
            assert listed[0]['flow_id'] == flow.id and listed[0]['host_flows'] >= 1
            assert listed[1]['flow_id'] is None

            plain = client.post(f'{API}/browser/screenshots', json={'page_id': 'T2'})

            assert plain.status_code == 201, plain.text
            assert plain.json()['file']['name'].startswith('browser-page-') and plain.json()['attachment_id'] is None

            issue = finding(client, target(client, '127.0.0.1')['id'])
            kept = client.post(f'{API}/browser/screenshots', json={'page_id': 'T1', 'finding_id': issue['id'], 'note': 'Reflected on the page'})

            assert kept.status_code == 201, kept.text
            body = kept.json()

            assert body['file']['name'].startswith('browser-127.0.0.1-') and body['file']['size'] == len(PNG)
            assert body['linked_flow_id'] == flow.id and body['attachment_id'] is not None

            requests = client.get(f'{API}/findings/{issue["id"]}/requests').json()
            attachments = client.get(f'{API}/attachments', params={'kind': 'finding', 'object_id': issue['id']}).json()

            assert [item['flow_id'] for item in requests] == [flow.id]
            assert [item['file_id'] for item in attachments] == [body['file']['id']]

            assert client.post(f'{API}/browser/screenshots', json={'page_id': 'gone'}).status_code == 404


def test_agents_cannot_use_the_browser(client: TestClient, workspace: dict) -> None:
    headers = bearer(default_token(client))

    assert client.get(f'{API}/browser/pages', headers=headers).status_code == 403
    assert client.post(f'{API}/browser/screenshots', json={'page_id': 'T1'}, headers=headers).status_code == 403
