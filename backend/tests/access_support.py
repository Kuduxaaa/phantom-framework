"""
A practice application for the access-check tests, with real per-user
behaviour, and helpers to seed captured requests and drive the REST API.

The application knows three test accounts by bearer token: `alice` and
`bob` (customers) and `root` (an administrator). Its endpoints are a
deliberate mix of right and wrong:

- `GET /` is a public homepage, the same bytes for everyone, signed out
  too (a public response, never a finding);
- `GET /api/me` is protected correctly: it answers each account with its
  own profile and refuses a signed-out client with 401;
- `GET /api/invoices/{id}` is a broken object reference (IDOR): it serves
  invoice 1 (Alice's) to any signed-in account without checking who owns
  it, and only refuses when signed out;
- `GET /admin/users` is an administration route left open to ordinary
  accounts: every signed-in account gets the full user list;
- `GET /api/leak` needs nobody signed in: it serves personal data to a
  signed-out client.

All of the above except `/` and `/api/me` are the leaks the check must
surface; `/` is public and `/api/me` is protected, so a good check stays
quiet about them.
"""

import asyncio
import threading

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional

from aiohttp import web


ACCOUNTS = {
    'alice-token': {'id': 11, 'name': 'Alice Brown', 'email': 'alice@example.com', 'role': 'customer'},
    'bob-token':   {'id': 12, 'name': 'Bob Carter',  'email': 'bob@example.com',   'role': 'customer'},
    'root-token':  {'id': 1,  'name': 'Root',         'email': 'root@example.com',  'role': 'admin'},
}

INVOICES = {
    '1': {'invoice': 'INV-1001', 'owner_id': 11, 'owner': 'alice@example.com', 'amount': 4210.75, 'items': ['Consulting', 'Hosting']},
    '2': {'invoice': 'INV-1002', 'owner_id': 12, 'owner': 'bob@example.com',   'amount': 118.00,  'items': ['Support']},
}


@dataclass
class App:
    """
    A running practice application.
    """

    port:     int = 0
    received: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def origin(self) -> str:
        return f'http://127.0.0.1:{self.port}'


def account_of(request: web.Request) -> Optional[Dict[str, Any]]:
    """
    The account a request is signed in as, by bearer token or session
    cookie; None when signed out.
    """

    token = ''
    header = request.headers.get('Authorization', '')

    if header.lower().startswith('bearer '):
        token = header[7:].strip()

    token = token or request.cookies.get('session', '')

    return ACCOUNTS.get(token)


async def handle(app: App, request: web.Request) -> web.StreamResponse:
    """
    The whole practice application.
    """

    await request.read()
    app.received.append({'method': request.method, 'path': request.path})
    account = account_of(request)
    path = request.path

    if path == '/':
        return web.Response(text='<html><body><h1>Shop</h1><p>Welcome to the public store.</p></body></html>', content_type='text/html')

    if path == '/api/me':
        if account is None:
            return web.json_response({'error': 'unauthenticated'}, status=401)

        return web.json_response({'id': account['id'], 'name': account['name'], 'email': account['email'], 'role': account['role']})

    if path.startswith('/api/invoices/'):
        if account is None:
            return web.json_response({'error': 'login required'}, status=401)

        invoice = INVOICES.get(path.rsplit('/', 1)[1])

        if invoice is None:
            return web.json_response({'error': 'not found'}, status=404)

        return web.json_response(invoice)

    if path == '/admin/users':
        if account is None:
            return web.json_response({'error': 'unauthenticated'}, status=401)

        return web.json_response({'users': [{'id': item['id'], 'email': item['email'], 'role': item['role']} for item in ACCOUNTS.values()]})

    if path == '/admin/settings':
        if account is None or account['role'] != 'admin':
            return web.json_response({'error': 'forbidden'}, status=403)

        return web.json_response({'flags': {'signups': True}, 'smtp_password': 'hunter2'})

    if path == '/api/leak':
        return web.json_response({'customers': [{'email': item['email'], 'name': item['name']} for item in ACCOUNTS.values() if item['role'] == 'customer']})

    if path == '/logout':
        return web.json_response({'ok': True})

    return web.json_response({'error': 'not found'}, status=404)


@contextmanager
def practice_app() -> Iterator[App]:
    """
    Run the practice application on 127.0.0.1 in its own thread and loop.
    """

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    app = App()
    state: Dict[str, Any] = {}

    async def start() -> None:
        server = web.Application()
        server.router.add_route('*', '/{tail:.*}', lambda request: handle(app, request))
        runner = web.AppRunner(server)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        state['runner'] = runner
        app.port = site._server.sockets[0].getsockname()[1]

    def run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        yield app

    finally:
        asyncio.run_coroutine_threadsafe(state['runner'].cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


# --- test helpers: seeding captured requests and driving the REST API ------

import time

from typing import Tuple

from fastapi.testclient import TestClient

from app.models import ProxyFlow


API = '/api/v1'


def access_url(vault_id: int) -> str:
    """
    The access-check routes of a vault.
    """

    return f'{API}/vaults/{vault_id}/access-checks'


def capture(client: TestClient, vault_id: int, app: App, path: str, token: str, body: Any, status: int = 200, method: str = 'GET') -> int:
    """
    Store one captured request and its answer in history, signed in as a
    token, exactly on the practice application's port.

    Returns:
        The flow id.
    """

    text = body if isinstance(body, (bytes, str)) else __import__('json').dumps(body)
    data = text.encode() if isinstance(text, str) else text

    async def insert() -> int:
        async with client.app.state.container.session_factory() as session:
            flow = ProxyFlow(
                vault_id         = vault_id,
                method           = method,
                scheme           = 'http',
                host             = '127.0.0.1',
                port             = app.port,
                path             = path,
                status_code      = status,
                in_scope         = True,
                request_headers  = [['Host', f'127.0.0.1:{app.port}'], ['Authorization', f'Bearer {token}'], ['Accept', 'application/json']],
                response_headers = [['content-type', 'application/json']],
                response_body    = data,
                response_size    = len(data),
            )
            session.add(flow)
            await session.commit()

            return flow.id

    return client.portal.call(insert)


def make_account(client: TestClient, vault_id: int, name: str, token: str, role: str) -> int:
    """
    Save a test account that signs in with a bearer token.

    Returns:
        The profile id.
    """

    response = client.post(f'{API}/vaults/{vault_id}/session-profiles', json={
        'name':    name,
        'role':    role,
        'headers': [{'name': 'Authorization', 'value': f'Bearer {token}'}],
    })

    assert response.status_code in (200, 201), response.text

    return response.json()['id']


def run_check(client: TestClient, vault_id: int, flow_ids: List[int], **fields: Any) -> Dict[str, Any]:
    """
    Start a check and wait for it to finish.

    Returns:
        The finished check with its rows.
    """

    response = client.post(access_url(vault_id), json={'flow_ids': flow_ids, **fields})

    assert response.status_code == 201, response.text

    return wait(client, vault_id, response.json()['id'])


def wait(client: TestClient, vault_id: int, check_id: int, seconds: float = 20.0) -> Dict[str, Any]:
    """
    Poll a check until it is no longer running.
    """

    deadline = time.monotonic() + seconds

    while time.monotonic() < deadline:
        response = client.get(f'{access_url(vault_id)}/{check_id}')

        assert response.status_code == 200, response.text
        check = response.json()

        if check['status'] != 'running':
            return check

        time.sleep(0.1)

    raise AssertionError(f'check {check_id} still running: {check["status"]}')


def row_for(check: Dict[str, Any], path: str) -> Dict[str, Any]:
    """
    The row of a check whose request path matches.
    """

    for row in check['rows']:
        if row['path'] == path:
            return row

    raise AssertionError(f'no row for {path} in {[row["path"] for row in check["rows"]]}')
