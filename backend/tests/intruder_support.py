"""
Helpers shared by the Intruder tests: a real local target server
(aiohttp, in its own thread and loop), attack helpers over the REST API,
and direct seeding of stored results.

The target answers every path; a few paths behave specially:

- `/slow?ms=<n>` waits n milliseconds and tracks how many requests are
  in progress at once (`peak`);
- `/flaky?k=<key>&fail=<n>` drops the connection without an answer for
  the first n requests with that key;
- `/hang` answers only after 3 seconds, past a test's timeout;
- `/redirect?to=<url>` answers 302 to the URL;
- `/status/<code>` answers with that status;
- anything else echoes the request as JSON: method, path, query, headers
  and body.
"""

import asyncio
import json
import threading
import time

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional

from aiohttp import web
from fastapi.testclient import TestClient

from app.models import Attack, AttackResult, AttackStatus


API = '/api/v1'


@dataclass
class Target:
    """
    A running target server.

    Attributes:
        port: TCP port on 127.0.0.1.
        received: Requests as they arrived: {method, path, query, headers, body, at}.
        peak: Most requests in progress at once.
    """

    port:     int = 0
    received: List[Dict[str, Any]] = field(default_factory=list)
    peak:     int = 0
    active:   int = 0
    attempts: Counter = field(default_factory=Counter)

    @property
    def origin(self) -> str:
        """
        `http://127.0.0.1:<port>`.
        """

        return f'http://127.0.0.1:{self.port}'

    def paths(self) -> List[str]:
        """
        Paths with query of every request received.
        """

        return [item['path'] + (f'?{item["query"]}' if item['query'] else '') for item in self.received]


async def handle(target: Target, request: web.Request) -> web.StreamResponse:
    """
    The target's single handler.
    """

    body = await request.read()

    target.received.append({
        'method':  request.method,
        'path':    request.path,
        'query':   request.query_string,
        'headers': [[name.decode('latin-1'), value.decode('utf-8', errors='replace')] for name, value in request.raw_headers],
        'body':    body.decode('utf-8', errors='replace'),
        'at':      time.monotonic(),
    })

    if request.path == '/slow':
        target.active += 1
        target.peak = max(target.peak, target.active)

        try:
            await asyncio.sleep(int(request.query.get('ms', '100')) / 1000)

        finally:
            target.active -= 1

        return web.Response(text='slow')

    if request.path == '/flaky':
        key = request.query.get('k', '')
        target.attempts[key] += 1

        if target.attempts[key] <= int(request.query.get('fail', '1')):
            request.transport.close()

            return web.Response(text='dropped')

        return web.Response(text=f'ok after {target.attempts[key]}')

    if request.path == '/hang':
        await asyncio.sleep(3)

    if request.path == '/redirect':
        raise web.HTTPFound(request.query['to'])

    if request.path.startswith('/status/'):
        return web.Response(status=int(request.path.rsplit('/', 1)[1]), text='status')

    echo = {
        'method':  request.method,
        'path':    request.path,
        'query':   request.query_string,
        'headers': target.received[-1]['headers'],
        'body':    body.decode('utf-8', errors='replace'),
    }

    return web.json_response(echo)


@contextmanager
def target_server() -> Iterator[Target]:
    """
    Run the target on 127.0.0.1 in its own thread and loop.

    Yields:
        Target.
    """

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    target = Target()
    state: Dict[str, Any] = {}

    async def start() -> None:
        """
        Bind the server.
        """

        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', lambda request: handle(target, request))

        runner = web.AppRunner(app)
        await runner.setup()

        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()

        state['runner'] = runner
        target.port = site._server.sockets[0].getsockname()[1]

    def run() -> None:
        """
        Thread body.
        """

        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        yield target

    finally:
        asyncio.run_coroutine_threadsafe(state['runner'].cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


def attacks_url(vault_id: int) -> str:
    """
    The attack routes of a vault.
    """

    return f'{API}/vaults/{vault_id}/attacks'


def template(path: str, method: str = 'GET', headers: Optional[List[str]] = None, body: str = '') -> str:
    """
    A raw request template.
    """

    lines = [f'{method} {path} HTTP/1.1', 'Host: 127.0.0.1', *(headers or [])]

    return '\r\n'.join(lines) + '\r\n\r\n' + body


def values(*items: str, position: Optional[str] = None, processing: Optional[list] = None) -> Dict[str, Any]:
    """
    An inline payload set.
    """

    found: Dict[str, Any] = {'source': {'kind': 'list', 'values': list(items)}}

    if position is not None:
        found['position'] = position

    if processing:
        found['processing'] = processing

    return found


def create(client: TestClient, vault_id: int, target: Optional[Target] = None, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Create an attack against the target (scheme, host, port filled in).

    The baseline ("Original") request is left off by default, so request
    counts are exactly the payloaded requests; a test that exercises the
    baseline passes `options={'baseline': True}`.
    """

    body = dict(fields)
    body['options'] = {'baseline': False, **body.get('options', {})}

    if target is not None:
        body.setdefault('scheme', 'http')
        body.setdefault('host', '127.0.0.1')
        body.setdefault('port', target.port)

    response = client.post(attacks_url(vault_id), json=body)

    assert response.status_code == status, response.text

    return response.json()


def action(client: TestClient, vault_id: int, attack_id: int, verb: str, status: int = 200) -> Dict[str, Any]:
    """
    Start, pause, resume or cancel.
    """

    response = client.post(f'{attacks_url(vault_id)}/{attack_id}/{verb}')

    assert response.status_code == status, response.text

    return response.json()


def get(client: TestClient, vault_id: int, attack_id: int) -> Dict[str, Any]:
    """
    One attack.
    """

    response = client.get(f'{attacks_url(vault_id)}/{attack_id}')

    assert response.status_code == 200, response.text

    return response.json()


def wait_for(client: TestClient, vault_id: int, attack_id: int, done: Callable[[Dict[str, Any]], bool], timeout: float = 15) -> Dict[str, Any]:
    """
    Poll an attack until a condition holds.
    """

    deadline = time.monotonic() + timeout

    while True:
        attack = get(client, vault_id, attack_id)

        if done(attack):
            return attack

        assert time.monotonic() < deadline, f'attack did not reach the state: {attack}'

        time.sleep(0.05)


def finished(client: TestClient, vault_id: int, attack_id: int, timeout: float = 15) -> Dict[str, Any]:
    """
    Wait until an attack is no longer running and its run has ended
    (requests in flight finished and written).
    """

    return wait_for(client, vault_id, attack_id, lambda attack: attack['status'] != 'running' and not attack['active'], timeout)


def results(client: TestClient, vault_id: int, attack_id: int, **query: Any) -> List[Dict[str, Any]]:
    """
    Every result, page by page.
    """

    found: List[Dict[str, Any]] = []
    after = None

    while True:
        params = {**query, 'limit': query.get('limit', 1000)}

        if after:
            params['after'] = after

        response = client.get(f'{attacks_url(vault_id)}/{attack_id}/results', params=params)

        assert response.status_code == 200, response.text

        page = response.json()
        found.extend(page['items'])
        after = page['next_cursor']

        if not after:
            return found


def seed_results(client: TestClient, vault_id: int, rows: List[Dict[str, Any]], status: str = AttackStatus.COMPLETED.value) -> int:
    """
    Store an attack and its results directly. Each row needs `idx` and may
    set any result column.

    Returns:
        The attack id.
    """

    async def store() -> int:
        """
        Insert in one unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            attack = Attack(
                vault_id     = vault_id,
                name         = 'seeded',
                status       = status,
                strategy     = 'sniper',
                scheme       = 'http',
                host         = '127.0.0.1',
                port         = 80,
                template     = 'GET /§x§ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n',
                positions    = [{'name': '1', 'start': 5, 'end': 6, 'char_start': 5, 'char_end': 6, 'base': 'x'}],
                payload_sets = [{'source': {'kind': 'list', 'values': ['a']}}],
                total        = len(rows),
                sent         = len(rows),
            )

            session.add(attack)
            await session.flush()

            for row in rows:
                session.add(AttackResult(**{
                    'attack_id':    attack.id,
                    'payloads':     [{'position': '1', 'value': f'p{row["idx"]}', 'captured': False}],
                    'payload_text': f'p{row["idx"]}',
                    'method':       'GET',
                    'url':          f'http://127.0.0.1/p{row["idx"]}',
                    'observed_at':  datetime.now(timezone.utc),
                    **row,
                }))

            await session.commit()

            return attack.id

    return client.portal.call(store)


def dumps(value: Any) -> str:
    """
    Compact JSON, for substring assertions.
    """

    return json.dumps(value, ensure_ascii=False)
