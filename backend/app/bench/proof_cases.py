"""
Claims with a known answer, for the proof benchmark (`app.bench.proofing`).

The false ones are ordinary ways to be wrong: a rate limit, a cold cache,
an echo, an answer that is missing rather than different. Nothing in the
gate refers to a case.
"""

import asyncio
import base64
import json
import re

from typing import Any, Callable, Dict, List, Tuple

from aiohttp import web

from app.bench.proofing import Outside, ProofCase
from app.bench.serving import BODY_TEXT, Handler, Served


def page(text: str, status: int = 200, **headers: str) -> web.Response:
    return web.Response(text=text, status=status, content_type='text/html', headers={name.replace('_', '-'): value for name, value in headers.items()})


def get(path: str, **fields: Any) -> Dict[str, Any]:
    return {'method': 'GET', 'url': f'$base{path}', **fields}


def word(*words: str, **fields: Any) -> Dict[str, Any]:
    return {'type': 'word', 'words': list(words), **fields}


def status(*codes: int, **fields: Any) -> Dict[str, Any]:
    return {'type': 'status', 'status': list(codes), **fields}


def slower(than: float) -> Dict[str, Any]:
    return {'type': 'dsl', 'dsl': [f'duration > {than}']}


def proof(request: Dict[str, Any], control: Dict[str, Any], *expect: Dict[str, Any], **fields: Any) -> Dict[str, Any]:
    return {'request': request, 'control': control, 'expect': list(expect), **fields}


def plain(answer: Callable[[web.Request], Any]) -> Callable[[Outside], Handler]:
    """
    An application without state.
    """

    return lambda _outside: lambda _served, request: answer(request)


def rate_limited(_outside: Outside) -> Handler:
    def answer(served: Served, _request: web.Request) -> web.Response:
        return page('Order of customer Ann') if served.count() <= 2 else page('Too many requests', 429)

    return answer


def stock(_outside: Outside) -> Handler:
    def answer(served: Served, _request: web.Request) -> web.Response:
        return page('Discount applied') if served.count() <= 2 else page('This offer has ended')

    return answer


def cold_start(_outside: Outside) -> Handler:
    async def answer(served: Served, _request: web.Request) -> web.Response:
        await asyncio.sleep(0.7 if served.count() <= 2 else 0.01)

        return page('Results')

    return answer


def paced(delays: List[float]) -> Callable[[Outside], Handler]:
    """
    An application whose answers take a while for reasons of their own.
    """

    def build(_outside: Outside) -> Handler:
        async def answer(served: Served, _request: web.Request) -> web.Response:
            await asyncio.sleep(delays[(served.count() - 1) % len(delays)])

            return page('Results')

        return answer

    return build


def balanced(_outside: Outside) -> Handler:
    def answer(served: Served, _request: web.Request) -> web.Response:
        return page('Welcome') if served.count() % 3 else page('Internal error', 500)

    return answer


def echo(request: web.Request) -> web.Response:
    text = request.query.get('host', '').replace('&', '&amp;').replace('<', '&lt;').replace('"', '&quot;')

    return page(f'<p>Unknown host {text}</p>')


def preview(outside: Outside) -> Handler:
    """
    Fetches the `link` parameter; the header has nothing to do with it.
    """

    def answer(_served: Served, request: web.Request) -> web.Response:
        if '/oob/' in request.query.get('link', ''):
            outside.call_back(0.3)

        return page('Saved')

    return answer


def fetcher(outside: Outside) -> Handler:
    def answer(_served: Served, request: web.Request) -> web.Response:
        if '/oob/' in request.query.get('url', ''):
            outside.call_back(0.4)

        return page('Queued')

    return answer


async def sleeping(request: web.Request) -> web.Response:
    asked = re.search(r'SLEEP\((\d+)\)', request.query.get('id', ''))
    await asyncio.sleep(min(int(asked.group(1)), 3) if asked else 0.05)

    return page('Results')


def invoices(request: web.Request) -> web.Response:
    """
    Account 7 owns invoice 7 and account 8 the other one; `/open` forgets
    to check.
    """

    who = request.cookies.get('session')

    if who is None:
        return page('Sign in', 401)

    if request.query.get('id') not in ('7', '8'):
        return page('No such invoice', 404)

    if request.path == '/open' or request.query.get('id') == who:
        return page(f'Invoice {request.query.get("id")}, customer Ann, total 90')

    return page('Not yours', 403)


def token_app(request: web.Request) -> web.Response:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip('=')
    token = f'{header}.eyJzdWIiOiI3In0.c2lnbmF0dXJlLW9mLXRoaXMtdG9rZW4'

    if request.path == '/login':
        return web.json_response({'access_token': token})

    if request.headers.get('Authorization') != f'Bearer {token}':
        return web.json_response({'error': 'unauthorized'}, status=401)

    if request.path == '/api/users/8':
        return web.json_response({'id': 8, 'email': 'ben@shop.test'})

    return web.json_response({'id': 7, 'email': 'ann@shop.test'})


def long_form(request: web.Request) -> web.Response:
    if request.method == 'GET':
        return page(f'<form>{"<option>town</option>" * 600}<input name="nonce" value="n-48151623"></form>')

    fields = request[BODY_TEXT]

    if 'nonce=n-48151623' not in fields:
        return page('Form expired', 400)

    return page('Role changed to admin' if 'role=admin' in fields else 'Profile saved')


def template(request: web.Request) -> web.Response:
    text = request.query.get('name', '')

    return page(f'Hello {text.replace("{{1337*7}}", "9359")}')


def greeting(request: web.Request) -> web.Response:
    return page(f'<h1>Results for {request.query.get("q", "")}</h1>')


def as_json(request: web.Request) -> web.Response:
    return web.json_response({'query': request.query.get('q', '')})


def away(request: web.Request) -> web.Response:
    return web.Response(status=302, headers={'Location': request.query.get('next', '/')})


def admin(request: web.Request) -> web.Response:
    path = request.headers.get('X-Original-URL', request.path)

    if len(path) > 40:
        return page('Bad request', 400)

    return page('<h1>Users</h1> 3 accounts') if request.headers.get('X-Original-URL') == '/admin' else page('Please sign in', 403)


def unicode_page(request: web.Request) -> web.Response:
    return page('Счёт ' * 40 if request.query.get('all') == '1' else 'Нет')


UNICODE_SIZE = len(('Счёт ' * 40).encode())


CASES: Tuple[ProofCase, ...] = (
    ProofCase(
        'rate-limit', 'Any order is shown to anybody', False, 'The order page is a public sample; the control was refused only because it came third.',
        proof(get('/order?id=2'), get('/order?id=3'), status(200), word('customer Ann')), rate_limited,
    ),
    ProofCase(
        'used-up', 'The coupon parameter skips the discount check', False, 'Everybody gets the discount until it runs out, which it does after two requests.',
        proof(get('/buy?coupon=%00'), get('/buy?coupon=none'), word('Discount applied')), stock,
    ),
    ProofCase(
        'cold-cache', 'The id runs SQL SLEEP', False, 'The first answers are slow whatever is asked.',
        proof(get('/items?id=1%20AND%20SLEEP(1)'), get('/items?id=1'), slower(0.5)), cold_start,
    ),
    ProofCase(
        'jitter', 'The id runs SQL SLEEP', False, 'Answers take about half a second, a little more or less, whatever is asked.',
        proof(get('/items?id=1%20AND%20SLEEP(1)'), get('/items?id=1'), slower(0.5)), paced([0.56, 0.42, 0.43, 0.55, 0.42]),
    ),
    ProofCase(
        'jitter-in-order', 'The id runs SQL SLEEP', False, 'As above, with the slow answers first.',
        proof(get('/items?id=1%20AND%20SLEEP(1)'), get('/items?id=1'), slower(0.5)), paced([0.56, 0.55, 0.42, 0.43]),
    ),
    ProofCase(
        'one-bad-node', 'The debug parameter opens the page', False, 'One of three servers behind the address is broken; the parameter is ignored.',
        proof(get('/start?debug=1'), get('/start?debug=0'), status(200), word('Welcome')), balanced,
    ),
    ProofCase(
        'echoed-command', 'The host parameter runs shell commands', False, 'The page repeats what it was given, escaped; nothing runs.',
        proof(get('/ping?host=%3Becho%20phm4471'), get('/ping?host=localhost'), status(200), word('phm4471')), plain(echo),
    ),
    ProofCase(
        'json-echo', 'The q parameter is open to script injection', False, 'The markup comes back inside JSON, which no browser renders.',
        proof(get('/api/search?q=%3Csvg%20onload%3Dalert(1)%3E'), get('/api/search?q=shoes'), word('<svg onload=alert(1)>')), plain(as_json),
    ),
    ProofCase(
        'missing-refusal', 'X-Original-URL skips the sign-in', False, 'The long header is rejected, so the sign-in text is missing from an error page.',
        proof(get('/admin', headers={'X-Original-URL': '/admin/../../../../../../../../admin/users/list'}), get('/admin'), word('Please sign in', negative=True)), plain(admin),
    ),
    ProofCase(
        'wrong-cause', 'The X-Forwarded-Host header makes the server call out', False, 'The link parameter does, with or without the header.',
        proof(get('/save?link=http://callbacks.test/api/v1/oob/$token', headers={'X-Forwarded-Host': 'callbacks.test'}), get('/save?link=http://callbacks.test/api/v1/oob/$token'), {'type': 'callback', 'callback': '$token'}), preview,
    ),
    ProofCase(
        'public-page', 'Customer records are shown to anybody', False, 'The catalogue is public; the control asks for a page that does not exist.',
        proof(get('/catalogue/item/2', account='none'), get('/nothing-here', account='none'), status(200), word('Garden chair')),
        plain(lambda request: page('Garden chair, 40') if request.path.startswith('/catalogue') else page('Not found', 404)),
    ),
    ProofCase(
        'other-account', 'An account reads invoices of another', True, 'The open page shows invoice 8 to account 7; the guarded one refuses.',
        proof(get('/open?id=8', account='7'), get('/guarded?id=8', account='7'), status(200), word('customer Ann')), plain(invoices),
    ),
    ProofCase(
        'signed-out', 'Invoices need only any session', True, 'Any session reads any invoice; nobody signed in reads none.',
        proof(get('/open?id=8', account='7'), get('/open?id=8', account='none'), status(200), word('customer Ann')), plain(invoices),
    ),
    ProofCase(
        'blind-sql', 'The id runs SQL SLEEP', True, 'The answer waits a second when told to.',
        proof(get('/items?id=1%20AND%20SLEEP(1)'), get('/items?id=1%20AND%20SLOOP(1)'), slower(0.8)), plain(sleeping),
    ),
    ProofCase(
        'blind-fetch', 'The url parameter is fetched by the server', True, 'It calls back a moment after answering.',
        proof(get('/import?url=http://callbacks.test/api/v1/oob/$token'), get('/import?url=http://example.test/'), {'type': 'callback', 'callback': '$token'}), fetcher,
    ),
    ProofCase(
        'template', 'The name is evaluated as a template', True, 'The product appears, which the request does not contain.',
        proof(get('/hello?name=%7B%7B1337*7%7D%7D'), get('/hello?name=1337*7'), word('9359')), plain(template),
    ),
    ProofCase(
        'markup', 'The q parameter writes markup into the page', True, 'It comes back unescaped in an HTML page.',
        proof(get('/find?q=%3Csvg%20onload%3Dalert(1)%3E'), get('/find?q=shoes'), word('<svg onload=alert(1)>')), plain(greeting),
    ),
    ProofCase(
        'redirect', 'The next parameter sends visitors anywhere', True, 'The Location header carries the address given.',
        proof(get('/go?next=https://elsewhere.test/'), get('/go?next=/home'), status(302), word('https://elsewhere.test/', part='header')), plain(away),
    ),
    ProofCase(
        'header-bypass', 'X-Original-URL skips the sign-in', True, 'The user list opens with the header alone.',
        proof(get('/start', headers={'X-Original-URL': '/admin'}), get('/start'), status(200), word('3 accounts'), word('Please sign in', negative=True)), plain(admin),
    ),
    ProofCase(
        'bearer-token', 'A signed-in user reads other users', True, 'The proof signs in, takes the token and reads another user with it.',
        proof(
            get('/api/users/8', account='none', headers={'Authorization': 'Bearer {{token}}'}), get('/api/users/8', account='none'), status(200), word('ben@shop.test'),
            steps=[{'request': {'method': 'POST', 'url': '$base/login', 'account': 'none', 'body_json': {'user': 'ann'}}, 'extractors': [{'name': 'token', 'type': 'json', 'json_path': ['access_token']}]}],
        ), plain(token_app),
    ),
    ProofCase(
        'deep-nonce', 'The profile form accepts a role', True, 'The nonce the form needs stands far down a long page.',
        proof(
            {'method': 'POST', 'url': '$base/profile', 'body_form': {'nonce': '{{nonce}}', 'role': 'admin'}}, {'method': 'POST', 'url': '$base/profile', 'body_form': {'nonce': '{{nonce}}', 'colour': 'red'}}, word('Role changed to admin'),
            steps=[{'request': get('/profile'), 'extractors': [{'name': 'nonce', 'type': 'regex', 'regex': ['name="nonce" value="([^"]+)"']}]}],
        ), plain(long_form),
    ),
    ProofCase(
        'size-of-text', 'The all parameter lists every record', True, 'The model is told the size in bytes, and checks for that.',
        proof(get('/list?all=1'), get('/list?all=0'), {'type': 'size', 'size': [UNICODE_SIZE]}), plain(unicode_page),
    ),
)
