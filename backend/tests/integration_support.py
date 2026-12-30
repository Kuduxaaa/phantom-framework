"""
Slack and Linear on this machine: one small server that speaks as much of
both as Phantom uses, over real HTTP and a real WebSocket.
"""

import asyncio
import json
import threading

from typing import Any, Dict, Iterator, List, Optional

import pytest

from aiohttp import WSMsgType, web
from fastapi.testclient import TestClient

from app.core.agents.egress import EgressRule
from app.services.integrations.clients import Endpoint
from tests.provider_support import create_provider, wait_for


ROOT = '/api/v1/integrations'

BOT, APP, KEY = 'xoxb-test-bot-token-0001', 'xapp-test-app-token-0002', 'lin_api_test_key_0003'

CHANNELS = [
    {'id': 'C1', 'name': 'security', 'is_private': False, 'is_member': True},
    {'id': 'C2', 'name': 'general', 'is_private': False, 'is_member': False},
]

TEAMS = [{'id': 'team-1', 'key': 'SEC', 'name': 'Security'}, {'id': 'team-2', 'key': 'OPS', 'name': 'Operations'}]


class FakeServices:
    """
    Slack under `/api` and `/socket`, Linear under `/graphql`.

    Attributes:
        calls: Slack methods called, with their arguments and token.
        linear: GraphQL requests received.
        acks: What Phantom answered envelopes with, by envelope id.
        comments: The comments Linear returns.
        issues: The issues it knows, with their `number`.
        refuse: Slack methods that fail, with the error.
        slow_down: Answer this many requests with 429 first.
        sockets: Socket Mode connections opened so far.
    """

    def __init__(self) -> None:
        self.calls: List[tuple] = []
        self.linear: List[dict] = []
        self.acks: Dict[str, dict] = {}
        self.comments: List[dict] = []
        self.issues: List[dict] = []
        self.refuse: Dict[str, str] = {}
        self.slow_down = 0
        self.sockets = 0
        self.viewer_is_app = False
        self.organization = 'org-1'
        self.port = 0
        self._open: Optional[web.WebSocketResponse] = None
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_until_complete(self._start())
        self._ready.set()
        self._loop.run_forever()

    async def _start(self) -> None:
        app = web.Application()
        app.add_routes([web.post('/api/{method}', self.slack), web.get('/socket', self.socket), web.post('/graphql', self.graphql)])
        self._runner = web.AppRunner(app, shutdown_timeout=0.2)
        await self._runner.setup()
        site = web.TCPSite(self._runner, '127.0.0.1', 0)
        await site.start()
        self.port = self._runner.addresses[0][1]

    def __enter__(self) -> 'FakeServices':
        self._thread.start()
        assert self._ready.wait(10)

        return self

    def __exit__(self, *_error: Any) -> None:
        asyncio.run_coroutine_threadsafe(self._runner.cleanup(), self._loop).result(10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)
        self._loop.close()

    def endpoint(self) -> Endpoint:
        return Endpoint(f'http://127.0.0.1:{self.port}', EgressRule('local', '127.0.0.1', self.port, frozenset()))

    def slowed(self) -> Optional[web.Response]:
        if self.slow_down <= 0:
            return None

        self.slow_down -= 1

        return web.json_response({'ok': False}, status=429, headers={'Retry-After': '0'})

    async def slack(self, request: web.Request) -> web.Response:
        method, form = request.match_info['method'], dict(await request.post())
        token = request.headers.get('Authorization', '').removeprefix('Bearer ')
        self.calls.append((method, form, token))
        slowed = self.slowed()

        if slowed is not None:
            return slowed

        if method in self.refuse:
            return web.json_response({'ok': False, 'error': self.refuse[method]})

        if token != (APP if method == 'apps.connections.open' else BOT):
            return web.json_response({'ok': False, 'error': 'invalid_auth'})

        answers = {
            'auth.test':             {'team': 'Acme', 'team_id': 'T1', 'user': 'phantom', 'user_id': 'UBOT'},
            'apps.connections.open': {'url': f'ws://127.0.0.1:{self.port}/socket'},
            'conversations.list':    {'channels': CHANNELS, 'response_metadata': {'next_cursor': ''}},
        }

        return web.json_response({'ok': True, **answers.get(method, {})})

    async def socket(self, request: web.Request) -> web.WebSocketResponse:
        opened = web.WebSocketResponse()
        await opened.prepare(request)
        self._open = opened
        self.sockets += 1
        await opened.send_json({'type': 'hello'})

        async for message in opened:
            if message.type is WSMsgType.TEXT:
                ack = json.loads(message.data)
                self.acks[ack['envelope_id']] = ack

        return opened

    async def graphql(self, request: web.Request) -> web.Response:
        body = await request.json()
        self.linear.append(body)
        slowed = self.slowed()

        if slowed is not None:
            return slowed

        if request.headers.get('Authorization') not in (KEY, f'Bearer {KEY}'):
            return web.json_response({'errors': [{'message': 'no', 'extensions': {'code': 'AUTHENTICATION_ERROR'}}]}, status=400)

        query, last = body['query'], {'hasNextPage': False, 'endCursor': None}

        if 'viewer' in query:
            data: Dict[str, Any] = {'viewer': {'id': 'u-owner', 'name': 'Owner', 'app': self.viewer_is_app}, 'organization': {'id': self.organization, 'name': 'Acme'}}

        elif 'teams(' in query:
            data = {'teams': {'nodes': TEAMS, 'pageInfo': last}}

        elif 'issues(' in query:
            data = {'issues': {'nodes': [item for item in self.issues if item['number'] in body['variables']['numbers']]}}

        elif 'issueCreate' in query:
            data = {'issueCreate': {'success': True, 'issue': {'identifier': 'SEC-42', 'url': 'https://linear.app/acme/issue/SEC-42/x'}}}

        elif 'commentCreate' in query:
            data = {'commentCreate': {'success': True, 'comment': {'id': 'reply'}}}

        else:
            allowed = body['variables']['teams']
            data = {'comments': {'nodes': [item for item in self.comments if item['issue']['team']['id'] in allowed], 'pageInfo': last}}

        return web.json_response({'data': data})

    def push(self, envelope: dict) -> None:
        """
        Send an envelope over the open Socket Mode connection.
        """

        assert self._open is not None
        asyncio.run_coroutine_threadsafe(self._open.send_json(envelope), self._loop).result(5)

    def hang_up(self) -> None:
        assert self._open is not None
        asyncio.run_coroutine_threadsafe(self._open.close(), self._loop).result(5)

    def said(self, method: str = 'chat.postMessage') -> List[dict]:
        """
        What Phantom wrote in Slack.
        """

        return [form for name, form, _token in self.calls if name == method]

    def replies(self) -> List[dict]:
        """
        What Phantom wrote in Linear.
        """

        return [body['variables']['input'] for body in self.linear if 'commentCreate' in body['query']]


@pytest.fixture(name='services')
def running_services(client: TestClient) -> Iterator[FakeServices]:
    """
    Both services, and an application that reaches them there.
    """

    with FakeServices() as fake:
        runtime = client.app.state.container.integrations
        runtime.endpoints = {'slack': fake.endpoint(), 'linear': fake.endpoint()}
        runtime.poll_seconds = runtime.sync_seconds = 0.1

        yield fake

        for kind in ('slack', 'linear'):
            client.delete(f'{ROOT}/{kind}')


def state(client: TestClient, kind: str) -> dict:
    return next(item for item in client.get(ROOT).json() if item['kind'] == kind)


def connect(client: TestClient, kind: str, places: Optional[List[str]] = None, **fields: Any) -> dict:
    """
    Connect a service with a model and its first place, and wait until
    Phantom listens.
    """

    provider = create_provider(client)
    tokens = {'bot_token': BOT, 'app_token': APP} if kind == 'slack' else {'api_key': KEY}
    response = client.put(f'{ROOT}/{kind}', json={**tokens, 'provider_id': provider['id'], 'confirm_sharing': True})

    assert response.status_code == 200, response.text

    chosen = places if places is not None else ['C1' if kind == 'slack' else 'team-1']
    response = client.patch(f'{ROOT}/{kind}', json={'place_ids': chosen, **fields})

    assert response.status_code == 200, response.text

    wait_for(lambda: state(client, kind)['state'] == 'listening')

    return provider


def questions(client: TestClient, kind: str) -> List[dict]:
    return client.get(f'{ROOT}/{kind}/questions').json()


def settled(client: TestClient, kind: str, count: int = 1) -> List[dict]:
    """
    The questions once `count` of them have ended.
    """

    return wait_for(lambda: (rows := questions(client, kind)) and len(rows) >= count and all(row['state'] != 'answering' for row in rows) and rows)
