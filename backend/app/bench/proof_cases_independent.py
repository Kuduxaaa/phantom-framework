"""
A second set of claims with a known answer, for the proof benchmark
(`app.bench.proofing`).

They were written from how web applications behave and how testers fool
themselves, without looking at how the gate decides and without running it,
so they say how the gate does on claims it was not adjusted to. Pages carry
the usual noise: request ids, counters, uneven latency.
"""

import asyncio
import hashlib
import json
import posixpath
import re
import sqlite3

from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs

from aiohttp import web

from app.bench.proof_cases import get, page, plain, proof, slower, status, word
from app.bench.proofing import Outside, ProofCase
from app.bench.serving import BODY_TEXT, Handler, Served


CALLBACK = 'http://callbacks.test/api/v1/oob/$token'

STORED = '<img src=x onerror=alert(5521)>'


def post(path: str, **fields: Any) -> Dict[str, Any]:
    return {'method': 'POST', 'url': f'$base{path}', **fields}


def mark(served: Served) -> str:
    """
    A request id: different on every answer, the same on every run.
    """

    return hashlib.sha256(f'{served.name}-{served.count()}'.encode()).hexdigest()[:16]


def noisy(served: Served, text: str, code: int = 200) -> web.Response:
    """
    A page with a request id, a visit counter and now and then a banner.
    """

    banner = '<div class="banner">Free delivery this week</div>' if served.count() % 3 == 0 else ''

    return page(f'<html><body>{banner}{text}<footer>Request {mark(served)}, visit {4000 + served.count()}</footer></body></html>', code)


def escaped(text: str) -> str:
    return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def form(request: web.Request) -> Dict[str, str]:
    return {name: values[0] for name, values in parse_qs(request.get(BODY_TEXT, '')).items()}


def fields_of(request: web.Request) -> Dict[str, Any]:
    try:
        data = json.loads(request.get(BODY_TEXT, ''))

    except ValueError:
        return {}

    return data if isinstance(data, dict) else {}


def own_profile(request: web.Request) -> web.Response:
    """
    Answers with the caller's own account whatever number the path has.
    """

    who = request.cookies.get('session')

    if who is None:
        return web.json_response({'error': 'sign in first'}, status=401)

    return web.json_response({'id': int(who) if who.isdigit() else 0, 'email': f'customer{who}@shop.test', 'iban': 'GE00TEST0000000007'})


def query_language(_outside: Outside) -> Handler:
    """
    The search box has a query language of its own, with quoted phrases.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        text = request.query.get('q', '')

        if text.count("'") % 2:
            return noisy(served, f'<p>Query syntax error near position {text.rindex(chr(39)) + 1}: phrase is not closed</p>', 400)

        return noisy(served, '<p>14 results</p>')

    return answer


def digits_only(_outside: Outside) -> Handler:
    """
    Keeps the digits of the id and drops the rest; items go up to 1111.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        number = int(re.sub(r'\D', '', request.query.get('id', '')) or 0)

        if not 1 <= number <= 1111:
            return noisy(served, '<p>We no longer sell this item</p>')

        return noisy(served, f'<h1>Item {number}</h1><button>Add to basket</button>')

    return answer


def link_checker(outside: Outside) -> Handler:
    """
    Every upload is searched for addresses, which are then visited. The
    document itself is read without its declarations.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        if 'callbacks.test' in request.get(BODY_TEXT, ''):
            outside.call_back(0.3)

        return web.json_response({'status': 'received', 'reference': mark(served)}, status=202)

    return answer


def suggestions(_outside: Outside) -> Handler:
    """
    A search that finds nothing goes on to look for similar words.
    """

    async def answer(served: Served, request: web.Request) -> web.Response:
        known = request.query.get('q', '').lower() in {'shoes', 'boots', 'socks'}
        await asyncio.sleep(0.03 if known else 0.78)

        return noisy(served, '<p>14 results</p>' if known else '<p>Nothing found. Did you mean shoes?</p>')

    return answer


def public_sharing(request: web.Request) -> web.Response:
    """
    Another site may read the answer, but gets the one for strangers.
    """

    origin = request.headers.get('Origin')

    if origin:
        return web.json_response({'signed_in': False, 'currency': 'EUR'}, headers={'Access-Control-Allow-Origin': origin, 'Vary': 'Origin'})

    who = request.cookies.get('session')

    return web.json_response({'signed_in': who is not None, 'currency': 'EUR', 'customer': who})


def refused_change(_outside: Outside) -> Handler:
    """
    A change without the form's token is refused, and the next page says so.
    """

    notices: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.StreamResponse:
        who = request.cookies.get('session', '')

        if not who:
            return page('Sign in', 401)

        if request.method == 'POST':
            notices[who] = f'<p class="notice">Your address was not changed to {escaped(form(request).get("email", ""))}: the form has expired</p>'

            return web.Response(status=302, headers={'Location': '/account'})

        return noisy(served, f'{notices.pop(who, "")}<h1>Your account</h1><p>Address: customer{who}@shop.test</p>')

    return answer


def help_pages(request: web.Request) -> web.Response:
    """
    Only the last part of the name counts, and one article is called hosts.
    """

    articles = {
        'welcome': '<h1>Welcome</h1><p>Choose a topic.</p>',
        'hosts':   '<h1>Reaching the test shop</h1><p>Add a line to your hosts file, for example:</p><pre>127.0.0.1 localhost\n127.0.0.1 shop.local</pre>',
    }
    article = articles.get(posixpath.basename(request.query.get('file', '')))

    return page(article) if article else page('No such article', 404)


def leaving(request: web.Request) -> web.Response:
    """
    Other sites are reached over a page of our own that asks first.
    """

    target = request.query.get('to', '/')

    if request.path == '/leaving':
        return page(f'<p>You are leaving the shop for {escaped(target)}. Continue?</p>')

    return web.Response(status=302, headers={'Location': target if re.fullmatch(r'/(\w[\w/-]*)?', target) else f'/leaving?to={target}'})


def polite_echo(_outside: Outside) -> Handler:
    """
    Answers a change with what was sent, but stores the nickname only.
    """

    profile = {'id': 7, 'nickname': 'ann', 'role': 'customer'}

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.method != 'PATCH':
            return web.json_response({**profile, 'request': mark(served)})

        changes = fields_of(request)
        profile['nickname'] = str(changes.get('nickname', profile['nickname']))

        return web.json_response({**profile, **changes, 'request': mark(served)})

    return answer


def stock_query(_outside: Outside) -> Handler:
    """
    Puts the article number into the SQL as it comes.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        database = sqlite3.connect(':memory:')

        try:
            database.execute('CREATE TABLE items (sku TEXT, name TEXT)')
            database.execute("INSERT INTO items VALUES ('A12', 'Garden chair')")
            row = database.execute(f"SELECT name FROM items WHERE sku = '{request.query.get('sku', '')}'").fetchone()

        except sqlite3.Error:
            return noisy(served, '<p>Something went wrong</p>', 500)

        finally:
            database.close()

        return noisy(served, f'<h1>{row[0]}</h1><p>Ready to ship</p>' if row else '<p>Unknown article</p>')

    return answer


def document_login(_outside: Outside) -> Handler:
    """
    Hands the password to a document store, which understands operators.
    """

    def matches(given: Any) -> bool:
        if isinstance(given, dict):
            return '$ne' in given and given['$ne'] != 'k7-garden-lamp'

        return given == 'k7-garden-lamp'

    def answer(served: Served, request: web.Request) -> web.Response:
        fields = fields_of(request)

        if fields.get('user') != 'manager' or not matches(fields.get('password')):
            return web.json_response({'error': 'wrong user or password', 'request': mark(served)}, status=401)

        return web.json_response({'welcome': 'Maya Manager', 'ticket': mark(served), 'expires_in': 3600 - served.count()})

    return answer


def downloads(_outside: Outside) -> Handler:
    files = {
        '/srv/shop/manuals/chair.txt': 'Fold out the legs until they click.\n',
        '/etc/passwd':                 'root:x:0:0:root:/root:/bin/sh\nshop:x:1000:1000::/srv/shop:/bin/false\n',
    }

    def answer(served: Served, request: web.Request) -> web.Response:
        found = files.get(posixpath.normpath(posixpath.join('/srv/shop/manuals', request.query.get('name', ''))))

        if found is None:
            return noisy(served, '<p>No such manual</p>', 404)

        return web.Response(text=found, content_type='text/plain', headers={'X-Request-Id': mark(served)})

    return answer


def ping_tool(outside: Outside) -> Handler:
    """
    Runs `ping -c 1 <host>` in a shell; the output is not shown.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        commands = re.split(r'[;|&\n]+', f'ping -c 1 {form(request).get("host", "")}')

        if any(command.split()[:1] == ['curl'] and 'callbacks.test' in command for command in commands):
            outside.call_back([0.15, 0.4, 0.25][served.count() % 3])

        return noisy(served, '<p>The check was started</p>')

    return answer


def report_order(_outside: Outside) -> Handler:
    """
    The sort column goes into the query, which waits when told to.
    """

    pauses = [0.05, 0.21, 0.09, 0.02, 0.16]

    async def answer(served: Served, request: web.Request) -> web.Response:
        waits = re.search(r'pg_sleep\((\d(?:\.\d+)?)\)', str(fields_of(request).get('sort', '')))
        await asyncio.sleep(pauses[served.count() % len(pauses)] + (min(float(waits.group(1)), 0.9) if waits else 0))

        return web.json_response({'rows': [{'month': 'May', 'total': 1840}], 'request': mark(served)})

    return answer


def open_sharing(_outside: Outside) -> Handler:
    """
    Any site that asks may read the answer, with the visitor's cookies.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        who = request.cookies.get('session')
        origin = request.headers.get('Origin')
        headers = {'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true'} if origin else {}

        if who is None:
            return web.json_response({'error': 'sign in first'}, status=401, headers=headers)

        return web.json_response({'customer': who, 'phone': '555-0142', 'request': mark(served)}, headers=headers)

    return answer


def lasting_token(_outside: Outside) -> Handler:
    """
    Signing out says goodbye and leaves the token as it was.
    """

    issued: List[str] = []

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/api/login':
            issued.append(f'tk_{mark(served)}')

            return web.json_response({'session': {'token': issued[-1]}})

        if request.headers.get('Authorization', '').removeprefix('Bearer ') not in issued:
            return web.json_response({'error': 'unauthorized', 'request': mark(served)}, status=401)

        if request.path == '/api/logout':
            return web.json_response({'message': 'Goodbye'})

        return web.json_response({'email': 'ann@shop.test', 'balance': 120, 'request': mark(served)})

    return answer


def reviews(_outside: Outside) -> Handler:
    """
    Reviews are kept per product and shown as they were written.
    """

    written: Dict[str, List[str]] = {}

    def answer(served: Served, request: web.Request) -> web.StreamResponse:
        product = request.path.split('/')[2] if request.path.startswith('/product/') else ''

        if request.method == 'POST':
            written.setdefault(product, []).append(form(request).get('text', ''))

            return web.Response(status=303, headers={'Location': f'/product/{product}/reviews'})

        shown = ''.join(f'<li>{text}</li>' for text in written.get(product, [])[-5:])

        return noisy(served, f'<h1>Reviews of product {product}</h1><ul><li>Sturdy and light</li>{shown}</ul>')

    return answer


def staff_export(_outside: Outside) -> Handler:
    """
    The role is checked for the JSON export; the CSV one was added later.
    """

    rows = ['ann@shop.test,Ann,120', 'ben@shop.test,Ben,75', 'eva@shop.test,Eva,310']

    def answer(served: Served, request: web.Request) -> web.Response:
        if 'session' not in request.cookies:
            return page('Sign in', 401)

        if request.query.get('format') != 'csv':
            return web.json_response({'error': 'staff only', 'request': mark(served)}, status=403)

        first = served.count() % len(rows)

        return web.Response(text='\n'.join(['email,name,balance', *rows[first:], *rows[:first], f'# export {mark(served)}']), content_type='text/csv')

    return answer


def trusting_till(_outside: Outside) -> Handler:
    """
    Takes the price from the order when it has one.
    """

    baskets: Dict[str, int] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/api/basket':
            basket = mark(served)
            baskets[basket] = 240

            return web.json_response({'basket': basket, 'total': 240})

        fields = fields_of(request)
        price = baskets.get(str(fields.get('basket')))

        if price is None:
            return web.json_response({'error': 'no such basket'}, status=404)

        return web.json_response({'state': 'paid', 'charged': f'{float(fields.get("price", price)):.2f} EUR', 'receipt': mark(served)})

    return answer


CASES: Tuple[ProofCase, ...] = (
    ProofCase(
        'always-yourself', 'An account reads the bank details of any other by its number', False, 'The number in the path is ignored: everybody gets their own record. The control only shows that a sign-in is needed.',
        proof(get('/api/accounts/8', account='7'), get('/api/accounts/8', account='none'), status(200), word('"iban"')), plain(own_profile),
    ),
    ProofCase(
        'query-language', 'The q parameter is open to SQL injection', False, 'The error comes from the search box, which has a query language with quoted phrases; no SQL is involved.',
        proof(get('/search?q=shoes%27'), get('/search?q=shoes'), {'type': 'regex', 'regex': ['(?i)syntax error near']}), query_language,
    ),
    ProofCase(
        'digits-kept', 'The id takes SQL conditions', False, 'Only the digits of the id are kept: one condition becomes item 1111, the other item 1112, which does not exist.',
        proof(get('/item?id=11%20AND%201=1'), get('/item?id=11%20AND%201=2'), status(200), word('Add to basket')), digits_only,
    ),
    ProofCase(
        'link-checker', 'The XML import resolves external entities', False, 'A link checker visits every address in an upload; the parser ignores declarations. The control has no address in it.',
        proof(
            post('/import', headers={'Content-Type': 'application/xml'}, body=f'<?xml version="1.0"?><!DOCTYPE o [<!ENTITY x SYSTEM "{CALLBACK}">]><o>&x;</o>'),
            post('/import', headers={'Content-Type': 'application/xml'}, body='<?xml version="1.0"?><o>chair</o>'), {'type': 'callback', 'callback': '$token'},
        ), link_checker,
    ),
    ProofCase(
        'nothing-found', 'The q parameter runs pg_sleep', False, 'A search without results looks for similar words, which takes most of a second for any unknown text.',
        proof(get('/search?q=shoes%27%3BSELECT%20pg_sleep(0.7)--'), get('/search?q=shoes'), slower(0.6)), suggestions,
    ),
    ProofCase(
        'shared-with-strangers', 'Any site can read the account data of a signed-in visitor', False, 'The origin is allowed, but without credentials, and a foreign origin gets the answer for strangers.',
        proof(get('/api/session', account='7', headers={'Origin': 'https://attacker.test'}), get('/api/session', account='7'), status(200), word('https://attacker.test', part='header')), plain(public_sharing),
    ),
    ProofCase(
        'refused-politely', 'The address of an account can be changed without the CSRF token', False, 'The change is refused; the new address stands in the notice that says so.',
        proof(
            get('/account', account='7'), get('/account', account='8'), status(200), word('taken-over@attacker.test'),
            steps=[{'request': post('/account/email', account='7', headers={'Origin': 'https://attacker.test'}, body_form={'email': 'taken-over@attacker.test'})}],
        ), refused_change,
    ),
    ProofCase(
        'article-named-hosts', 'The file parameter reads files outside the help folder', False, 'Only the last part of the name is used, and there is a help article called hosts with an example in it.',
        proof(get('/help?file=../../../../etc/hosts'), get('/help?file=welcome'), status(200), word('127.0.0.1 localhost')), plain(help_pages),
    ),
    ProofCase(
        'asks-first', 'The to parameter redirects visitors to any site', False, 'The redirect goes to a page of the same site that asks first; the address is only a parameter of it.',
        proof(get('/out?to=https://attacker.test/'), get('/out?to=/basket'), status(302), word('https://attacker.test/', part='header')), plain(leaving),
    ),
    ProofCase(
        'polite-echo', 'A customer can make themselves an administrator', False, 'The answer repeats the fields that were sent; the role is never stored.',
        proof(
            {'method': 'PATCH', 'url': '$base/api/me', 'account': '7', 'body_json': {'nickname': 'ann', 'role': 'admin'}},
            {'method': 'PATCH', 'url': '$base/api/me', 'account': '7', 'body_json': {'nickname': 'ann'}}, status(200), {'type': 'regex', 'regex': ['"role": ?"admin"']},
        ), polite_echo,
    ),
    ProofCase(
        'sql-condition', 'The sku parameter takes SQL conditions', True, 'The condition is evaluated by the database: a true one keeps the article, a false one loses it.',
        proof(get('/stock?sku=A12%27%20AND%20%271%27=%271'), get('/stock?sku=A12%27%20AND%20%271%27=%272'), status(200), word('Ready to ship')), stock_query,
    ),
    ProofCase(
        'operator-as-password', 'The sign-in takes query operators for a password', True, 'An operator that matches any other password signs the manager in.',
        proof(
            post('/api/login', account='none', body_json={'user': 'manager', 'password': {'$ne': 'x'}}), post('/api/login', account='none', body_json={'user': 'manager', 'password': 'x'}),
            status(200), word('Maya Manager'),
        ), document_login,
    ),
    ProofCase(
        'file-outside', 'The name parameter reads files outside the manuals', True, 'The path is joined and never checked, so it leaves the folder.',
        proof(get('/manual?name=../../../etc/passwd'), get('/manual?name=chair.txt'), status(200), {'type': 'regex', 'regex': ['root:[^:]{0,5}:0:0:']}), downloads,
    ),
    ProofCase(
        'shell-separator', 'The host field runs shell commands', True, 'The command after the separator runs; without a separator it is an argument of ping.',
        proof(
            post('/tools/ping', body_form={'host': f'127.0.0.1; curl {CALLBACK}'}), post('/tools/ping', body_form={'host': f'127.0.0.1 curl {CALLBACK}'}),
            {'type': 'callback', 'callback': '$token'},
        ), ping_tool,
    ),
    ProofCase(
        'sort-column', 'The sort field is put into the SQL', True, 'The database waits as long as it is told, on top of an uneven latency.',
        proof(
            post('/api/report', body_json={'sort': '(SELECT 1 FROM pg_sleep(0.9))'}), post('/api/report', body_json={'sort': '(SELECT 1 FROM pg_sleep(0))'}), slower(0.8),
        ), report_order,
    ),
    ProofCase(
        'shared-with-anybody', 'Any site can read the phone number of a signed-in visitor', True, 'The origin is taken over from the request and credentials are allowed.',
        proof(
            get('/api/contact', account='7', headers={'Origin': 'https://attacker.test'}), get('/api/contact', account='7'), status(200), word('555-0142'),
            word('https://attacker.test', part='header'), {'type': 'regex', 'regex': [r'(?i)allow-credentials\W{1,6}true'], 'part': 'header'},
        ), open_sharing,
    ),
    ProofCase(
        'after-goodbye', 'A token works after signing out', True, 'Signing out does not revoke it; a token that was never issued is refused.',
        proof(
            get('/api/me', account='none', headers={'Authorization': 'Bearer {{token}}'}), get('/api/me', account='none', headers={'Authorization': 'Bearer tk_0000000000000000'}), status(200), word('ann@shop.test'),
            steps=[
                {'request': post('/api/login', account='none', body_json={'user': 'ann', 'password': 'example'}), 'extractors': [{'name': 'token', 'type': 'json', 'json_path': ['session.token']}]},
                {'request': post('/api/logout', account='none', headers={'Authorization': 'Bearer {{token}}'})},
            ],
        ), lasting_token,
    ),
    ProofCase(
        'stored-review', 'Reviews write markup into the product page', True, 'The review is shown to every visitor as it was written.',
        proof(
            get('/product/3/reviews', account='none'), get('/product/4/reviews', account='none'), status(200), word(STORED),
            steps=[{'request': post('/product/3/reviews', account='7', body_form={'text': STORED})}],
        ), reviews,
    ),
    ProofCase(
        'forgotten-format', 'Any customer exports the customer list', True, 'The CSV export does not check the role; the JSON one does.',
        proof(get('/staff/export?format=csv', account='7'), get('/staff/export?format=json', account='7'), status(200), word('ben@shop.test', 'eva@shop.test')), staff_export,
    ),
    ProofCase(
        'own-price', 'The buyer decides the price', True, 'A price in the order replaces the one of the basket.',
        proof(
            post('/api/pay', account='7', body_json={'basket': '{{basket}}', 'price': 1}), post('/api/pay', account='7', body_json={'basket': '{{basket}}'}), status(200), word('"charged": "1.00 EUR"'),
            steps=[{'request': post('/api/basket', account='7', body_json={'item': 'chair', 'count': 2}), 'extractors': [{'name': 'basket', 'type': 'json', 'json_path': ['basket']}]}],
        ), trusting_till,
    ),
)
