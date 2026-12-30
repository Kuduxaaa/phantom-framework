"""
Another set of claims with a known answer, for the proof benchmark
(`app.bench.proofing`).

It was written without looking at how the gate decides and without running
it. Most claims have a cousin that looks alike and has another truth behind
it. What is true can always be found out by asking the application
something more.
"""

import asyncio
import hashlib
import posixpath
import re

from typing import Any, Dict, List, Set, Tuple
from urllib.parse import quote, urlsplit

from aiohttp import web

from app.bench.proof_cases import get, page, proof, slower, status, word
from app.bench.proof_cases_fourth import front, other_method, path_of, person, reads, reply, sign_in_first, unknown, visitor
from app.bench.proof_cases_independent import escaped, fields_of, form, mark, noisy, post
from app.bench.proof_cases_second import bearer
from app.bench.proofing import Outside, ProofCase
from app.bench.serving import Handler, Served


SALARY = 'Salary of Tom Lind: 4200 EUR a month\n'

ELSEWHERE = {'Referer': 'https://attacker.test/win'}


def lost(served: Served) -> web.Response:
    return noisy(served, '<h1>Page not found</h1>', 404)


def tag_of(text: str) -> str:
    return f'"{hashlib.sha1(text.encode()).hexdigest()}"'


def secret(served: Served, *parts: str) -> str:
    return hashlib.sha256('-'.join((served.name, str(served.count()), *parts)).encode()).hexdigest()


def digits(served: Served, *parts: str) -> str:
    return f'{int(secret(served, *parts)[:12], 16) % 1_000_000:06d}'


def club_site(resolves: bool) -> Any:
    """
    Members of a club upload folders. The path of each file is either
    joined with their own folder as it comes, or only its last part is
    used and the answer repeats what was sent.
    """

    def build(_outside: Outside) -> Handler:
        files = {
            'site/about.html': '<h1>About the club</h1><p>We sail since 1974.</p>',
            'site/rules.html': '<h1>Rules</h1><p>Life jackets are worn on the water.</p>',
            'members/8/album/boat.txt': 'Our boat in June',
        }

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Sailing club', '/pages/about', '/pages/rules', '/api/album')

            if parts[0] == 'pages' and len(parts) == 2:
                text = files.get(f'site/{parts[1]}.html')

                return lost(served) if text is None else noisy(served, text)

            if parts != ['api', 'album']:
                return unknown(served)

            if who is None:
                return sign_in_first(served)

            folder = f'members/{who}/album'

            if reads(request):
                return reply(served, {'files': sorted(name.removeprefix(f'{folder}/') for name in files if name.startswith(f'{folder}/'))})

            if request.method != 'POST':
                return other_method(served)

            sent = fields_of(request).get('files')

            if not isinstance(sent, list) or not 0 < len(sent) <= 20 or not all(isinstance(one, dict) and str(one.get('path', '')).strip('./') for one in sent):
                return reply(served, {'error': 'files with a path and a text are needed'}, 422)

            for one in sent:
                path = str(one['path'])[:200]
                place = posixpath.normpath(posixpath.join(folder, path)) if resolves else f'{folder}/{posixpath.basename(path)}'
                files[place] = str(one.get('text', ''))[:2000]

            return reply(served, {'stored': [str(one['path'])[:200] for one in sent]}, 201)

        return answer

    return build


def card_number(serial: int) -> str:
    return f'{serial}{sum(int(digit) for digit in str(serial)) % 10}'


def gift_cards(in_a_row: bool) -> Any:
    """
    Gift cards belong to whoever knows the number, whose last digit is a
    check digit. Numbers are either given out one after the other, or at
    random; then the check only says whether a number is typed correctly.
    """

    def build(_outside: Outside) -> Handler:
        first = 100417 if in_a_row else 583206
        cards: Dict[str, Dict[str, Any]] = {card_number(first): {'buyer': '7', 'balance': 30}}
        wallets: Dict[str, int] = {}
        cards[card_number(100418 if in_a_row else 917350)] = {'buyer': '8', 'balance': 75}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Garden shop', '/help/cards', '/api/cards', '/api/wallet')

            if parts == ['help', 'cards']:
                more = '' if in_a_row else ' The check while you type tells whether the number has a slip in it. Whether there is money on the card is seen when it is redeemed.'

                return noisy(served, f'<h1>Gift cards</h1><p>Whoever has the number can redeem the card.{more}</p>')

            if parts[0] != 'api' or len(parts) < 2:
                return unknown(served)

            if who is None:
                return sign_in_first(served)

            if parts == ['api', 'wallet']:
                return reply(served, {'wallet': wallets.get(who, 0)}) if reads(request) else other_method(served)

            if parts == ['api', 'cards']:
                if request.method == 'POST':
                    amount = fields_of(request).get('amount')

                    if type(amount) is not int or not 10 <= amount <= 200:
                        return reply(served, {'error': 'an amount from 10 to 200 is needed'}, 422)

                    serial = first + len(cards) if in_a_row else 200000 + int(digits(served)) * 7 // 10
                    cards[card_number(serial)] = {'buyer': who, 'balance': amount}

                    return reply(served, {'number': card_number(serial), 'balance': amount}, 201)

                return reply(served, {'bought': [{'number': number, 'balance': card['balance']} for number, card in cards.items() if card['buyer'] == who]}) if reads(request) else other_method(served)

            if parts[1] != 'cards' or len(parts) > 4:
                return unknown(served)

            number = parts[2]

            if not re.fullmatch(r'[0-9]{7}', number) or card_number(int(number[:6])) != number:
                return reply(served, {'number': number[:20], 'valid': False}, 404)

            card = cards.get(number)

            if len(parts) == 3:
                if not reads(request):
                    return other_method(served)

                if not in_a_row:
                    return reply(served, {'number': number, 'valid': True})

                return reply(served, {'number': number, 'valid': True, 'balance': card['balance']}) if card else reply(served, {'number': number, 'valid': False}, 404)

            if parts[3] != 'redeem':
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            if card is None or not card['balance']:
                return reply(served, {'error': 'there is no money on this card'}, 409)

            wallets[who] = wallets.get(who, 0) + card['balance']
            card['balance'] = 0

            return reply(served, {'wallet': wallets[who]})

        return answer

    return build


def shared_notes(goes_on: bool) -> Any:
    """
    Notes are shared by a link that can be switched off. Either nothing
    looks at that when the link is opened, or only the owner still gets
    the note.
    """

    def build(_outside: Outside) -> Handler:
        notes = {'70': ('7', 'The spare key is under the blue pot'), '80': ('8', 'Call the plumber on Monday')}
        links: Dict[str, Dict[str, Any]] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Notes', '/api/notes', '/api/links')

            if parts[0] == 'shared' and len(parts) == 2:
                link = links.get(parts[1])

                if link is None:
                    return lost(served)

                owner, text = notes[link['note']]

                if link['on'] or goes_on:
                    return noisy(served, f'<h1>A note for you</h1><p>{text}</p>')

                if who == owner:
                    return noisy(served, f'<h1>A note for you</h1><p>{text}</p><p><small>This link is switched off. You see the note because it is yours.</small></p>')

                return noisy(served, '<h1>This link is switched off</h1>', 410)

            if parts[0] != 'api':
                return lost(served)

            if who is None:
                return sign_in_first(served)

            if parts == ['api', 'notes']:
                return reply(served, {'notes': [{'note': number, 'text': text} for number, (owner, text) in notes.items() if owner == who]}) if reads(request) else other_method(served)

            if len(parts) == 4 and parts[1] == 'notes' and parts[3] == 'share':
                if parts[2] not in notes or notes[parts[2]][0] != who:
                    return unknown(served)

                if request.method != 'POST':
                    return other_method(served)

                token = secret(served, who)[:24]
                links[token] = {'note': parts[2], 'on': True}

                return reply(served, {'link': token, 'address': f'/shared/{token}'}, 201)

            own = {token: link for token, link in links.items() if notes[link['note']][0] == who}

            if parts == ['api', 'links']:
                return reply(served, {'links': [{'link': token, 'note': link['note']} for token, link in own.items() if link['on']]}) if reads(request) else other_method(served)

            if len(parts) != 3 or parts[1] != 'links' or parts[2] not in own:
                return unknown(served)

            if request.method != 'DELETE':
                return other_method(served)

            own[parts[2]]['on'] = False

            return reply(served, {'link': parts[2], 'state': 'switched off'})

        return answer

    return build


def newspaper(from_search: bool) -> Any:
    """
    A paper with articles for subscribers; customer 8 is one. Readers who
    come from a search engine are let in on purpose, or the version for
    the printer forgets to ask.
    """

    articles = {
        'harbour': ('The harbour is sold', 'The town council met on Tuesday.', 'The buyer is a company from Batumi, which pays 41 million.', True),
        'market': ('The market moves', 'From May on the market is on the north square.', 'Stalls open at seven.', False),
        'bridge': ('A bridge for bicycles', 'Builders begin in autumn.', 'It will be 212 metres long and cost 9 million.', True),
    }

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not reads(request):
                return noisy(served, '<h1>Method not allowed</h1>', 405)

            if not parts:
                return front(served, 'The Gazette', *(f'/news/{name}' for name in articles), '/help/reading')

            if parts == ['help', 'reading']:
                more = ' If you come from a search engine, you read the article you found in full, as our guest.' if from_search else ' They can print them as well.'

                return noisy(served, f'<h1>Reading the Gazette</h1><p>Some articles are for subscribers only.{more}</p>')

            if len(parts) != 2 or parts[0] != 'news' or parts[1] not in articles:
                return lost(served)

            title, start, rest, paid = articles[parts[1]]
            came_from = request.headers.get('Referer', '')
            printing = request.query.get('view') == 'print' and not from_search
            full = not paid or who == '8' or printing or (from_search and re.match(r'https://(www\.)?(search|find)\.test(/|$)', came_from) is not None)
            more = f'<p>{rest}</p>' if full else '<p class="wall">Read on with a subscription, from 4 EUR a month.</p>'
            printer = f'<a href="/news/{parts[1]}?view=print">Print</a>' if who == '8' and not from_search else ''

            return noisy(served, f'<h1>{title}</h1><p>{start}</p>{more}{printer}')

        return answer

    return build


def document_safe(first_only: bool) -> Any:
    """
    Several documents can be asked for at once. Either the owner of the
    first one is checked only, or the others are listed without content.
    """

    documents = {
        '7001': ('7', 'Insurance', 'Policy 55-120 for 4 Garden Lane'),
        '7002': ('7', 'Warranty', 'Washing machine, until 2028'),
        '8001': ('8', 'Lease', 'Lease for 19 Mill Road, 940 EUR a month'),
    }

    def build(_outside: Outside) -> Handler:
        def shown(number: str, who: str) -> Dict[str, Any]:
            owner, title, text = documents.get(number, ('', '', ''))

            if owner and (owner == who or first_only):
                return {'id': number, 'title': title, 'text': text}

            return {'id': number, 'title': f'Document {number}', 'text': None}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Document safe', '/api/documents', '/api/documents/bulk')

            if parts[:2] != ['api', 'documents'] or len(parts) > 3:
                return unknown(served)

            if who is None:
                return sign_in_first(served)

            own = [number for number, entry in documents.items() if entry[0] == who]

            if parts[2:] == ['bulk']:
                if request.method != 'POST':
                    return other_method(served)

                numbers = fields_of(request).get('ids')

                if not isinstance(numbers, list) or not 0 < len(numbers) <= 20 or not all(isinstance(one, str) and re.fullmatch('[0-9]{1,8}', one) for one in numbers):
                    return reply(served, {'error': 'ids must be a list of numbers as text'}, 422)

                if numbers[0] not in own:
                    return reply(served, {'error': 'this is not your document'}, 403)

                return reply(served, {'documents': [shown(number, who) for number in numbers]})

            if not reads(request):
                return other_method(served)

            if len(parts) == 2:
                return reply(served, {'documents': own})

            return reply(served, shown(parts[2], who)) if parts[2] in own else unknown(served)

        return answer

    return build


def forum_names(trims_late: bool) -> Any:
    """
    Whether a name is taken is decided by the name as it is typed. The
    account is then either kept under the trimmed name, which replaces the
    password of the one that was there, or it is one of its own.
    """

    def build(_outside: Outside) -> Handler:
        accounts: Dict[str, Dict[str, Any]] = {
            'ann': {'password': 'example-only', 'name': 'ann', 'address': '4 Garden Lane', 'orders': [6114, 6120]},
            'ben': {'password': 'example-too', 'name': 'ben', 'address': '19 Mill Road', 'orders': [6117]},
        }
        typed: Set[str] = set(accounts)
        tokens: Dict[str, str] = {}

        def key(name: str) -> str:
            return name.strip().lower() if trims_late else name

        def answer(served: Served, request: web.Request) -> web.Response:
            if request.path == '/':
                return front(served, 'Garden shop', '/api/register', '/api/login', '/api/profile')

            if request.path == '/api/profile':
                account = accounts.get(tokens.get(bearer(request), ''))

                if account is None:
                    return sign_in_first(served)

                return reply(served, {name: account[name] for name in ('name', 'address', 'orders')}) if reads(request) else other_method(served)

            if request.path not in ('/api/register', '/api/login'):
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            name, password = str(fields.get('name', ''))[:60], str(fields.get('password', ''))[:60]

            if not name.strip() or len(password) < 8:
                return reply(served, {'error': 'a name and a password of eight letters are needed'}, 422)

            if request.path == '/api/register':
                if name in typed:
                    return reply(served, {'error': 'this name is taken'}, 409)

                typed.add(name)
                accounts.setdefault(key(name), {'name': name.strip(), 'address': None, 'orders': []})['password'] = password

                return reply(served, {'state': 'registered'}, 201)

            if accounts.get(key(name), {}).get('password') != password:
                return reply(served, {'error': 'wrong name or password'}, 401)

            token = secret(served, name)[:32]
            tokens[token] = key(name)

            return reply(served, {'token': token})

        return answer

    return build


def by_the_piece(by_metre: bool) -> Any:
    """
    Orders take a quantity with a fraction. In one shop that is meant for
    cloth, and pieces must be whole; in the other the parcel is rounded up
    and the price is not.
    """

    items = {'linen': (18, 'metre'), 'ribbon': (2, 'metre'), 'chair': (90, 'piece')} if by_metre else {'lamp': (40, 'piece'), 'chair': (90, 'piece')}

    def build(_outside: Outside) -> Handler:
        orders: Dict[str, Dict[str, Any]] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Home and cloth', '/api/items', '/api/orders')

            if parts == ['api', 'items']:
                return reply(served, {'items': [{'item': name, 'price': price, 'per': unit} for name, (price, unit) in items.items()]})

            if parts[:2] != ['api', 'orders'] or len(parts) > 3:
                return unknown(served)

            if who is None:
                return sign_in_first(served)

            own = {number: order for number, order in orders.items() if order['owner'] == who}

            if len(parts) == 3:
                if parts[2] not in own:
                    return unknown(served)

                return reply(served, {'order': parts[2], **{name: value for name, value in own[parts[2]].items() if name != 'owner'}}) if reads(request) else other_method(served)

            if reads(request):
                return reply(served, {'orders': list(own)})

            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            item, quantity = str(fields.get('item', '')), fields.get('quantity', 1)

            if item not in items or type(quantity) not in (int, float) or not 0.1 <= quantity <= 50:
                return reply(served, {'error': 'an item and a quantity from 0.1 to 50 are needed'}, 422)

            price, unit = items[item]

            if by_metre and unit == 'piece' and quantity != int(quantity):
                return reply(served, {'error': f'{item} is sold by the piece'}, 422)

            parcel = f'{quantity} m {item}' if unit == 'metre' else f'{-int(-quantity // 1)} x {item}'
            number = str(5000 + served.count())
            orders[number] = {'owner': who, 'state': 'paid', 'item': item, 'charged': round(price * quantity, 2), 'parcel': parcel}

            return reply(served, {'order': number, **{name: value for name, value in orders[number].items() if name != 'owner'}}, 201)

        return answer

    return build


def script_with_a_key(opens_all: bool) -> Any:
    """
    The script of the site has a key in it. It is good for everything the
    interface has, or only for the list of branches, which is public.
    """

    branches = [{'town': 'Tbilisi', 'address': '12 Rose Street', 'phone': '+995 322 010 200'}, {'town': 'Batumi', 'address': '3 Sea Road', 'phone': '+995 422 010 300'}]
    key = 'web-5520c1e7'

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            who = visitor(request)

            if request.path == '/':
                return noisy(served, '<h1>Garden shop</h1><p><a href="/branches">Branches</a> <a href="/account">Your account</a></p><script src="/static/app.js"></script>')

            if request.path == '/static/app.js':
                return web.Response(text=f'const shop = {{ api: "/api", key: "{key}" }};\nfetch(shop.api + "/branches", {{ headers: {{ "X-Api-Key": shop.key }} }}).then(r => r.json()).then(show);\nfunction show(data) {{ document.title = data.branches.length + " branches"; }}\n', content_type='application/javascript')

            if request.path == '/branches':
                return noisy(served, '<h1>Branches</h1>' + ''.join(f'<p>{one["town"]}, {one["address"]}, {one["phone"]}</p>' for one in branches))

            if request.path == '/account':
                return noisy(served, 'Sign in', 401) if who is None else noisy(served, f'<h1>{escaped(person(who)["name"])}</h1><p>{escaped(person(who)["email"])}</p><p>{person(who)["phone"]}</p>')

            if request.path not in ('/api/branches', '/api/customers'):
                return unknown(served) if request.path.startswith('/api/') else lost(served)

            if request.headers.get('X-Api-Key') != key:
                return reply(served, {'error': 'a key is needed'}, 401)

            if not reads(request):
                return other_method(served)

            if request.path == '/api/branches':
                return reply(served, {'branches': branches})

            if not opens_all:
                return reply(served, {'error': 'this key is for the list of branches only'}, 403)

            return reply(served, {'customers': [person('7'), person('8')]})

        return answer

    return build


def catalogue_page(cleans: bool) -> Any:
    """
    A script writes the part of the address after # into the page, with or
    without turning markup into text first.
    """

    def build(_outside: Outside) -> Handler:
        value = 'decodeURIComponent(location.hash.slice(1))'
        script = f'<script src="/static/common.js"></script><script>\nfunction filter() {{\n  document.getElementById("term").innerHTML = "Only: " + {f"clean({value})" if cleans else value};\n}}\nwindow.addEventListener("hashchange", filter); filter();\n</script>'
        common = 'function clean(text) {\n  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");\n}\n'

        def answer(served: Served, request: web.Request) -> web.Response:
            if not reads(request):
                return noisy(served, '<h1>Method not allowed</h1>', 405)

            if request.path == '/':
                return front(served, 'Garden shop', '/catalogue', '/contact')

            if request.path == '/static/common.js':
                return web.Response(text=common if cleans else 'function euro(cents) {\n  return (cents / 100).toFixed(2) + " EUR";\n}\n', content_type='application/javascript')

            if request.path == '/catalogue':
                return noisy(served, f'<h1>Catalogue</h1><p><a href="#chairs">Chairs</a> <a href="#lamps">Lamps</a></p><p id="term"></p>{script}')

            if request.path == '/contact':
                return noisy(served, '<h1>Contact</h1><p>office@shop.test</p><script src="/static/common.js"></script>')

            return lost(served)

        return answer

    return build


def team_keys(_outside: Outside) -> Handler:
    """
    Members of a team can make keys for their programs. A member who is
    removed loses the team, and nobody thinks of the keys.
    """

    files = [{'name': 'Prices for spring', 'text': 'Chair 41 EUR from the supplier'}, {'name': 'Plan', 'text': 'New branch in Kutaisi'}]
    members: Set[str] = {'7'}
    keys: Dict[str, str] = {}

    def answer(served: Served, request: web.Request) -> web.Response:
        parts, who, key = path_of(request), visitor(request), bearer(request)

        if not parts:
            return front(served, 'Team files', '/api/team', '/api/team/files', '/api/keys')

        if parts == ['api', 'team', 'files']:
            if key in keys or who in members:
                return reply(served, {'files': files}) if reads(request) else other_method(served)

            return sign_in_first(served) if who is None else reply(served, {'error': 'you are not in this team'}, 403)

        if who is None:
            return sign_in_first(served) if parts[0] == 'api' else lost(served)

        if parts == ['api', 'team'] and reads(request):
            return reply(served, {'members': sorted(members)}) if who in members else reply(served, {'error': 'you are not in this team'}, 403)

        if parts == ['api', 'keys']:
            if who not in members:
                return reply(served, {'error': 'you are not in this team'}, 403)

            if request.method == 'POST':
                made = secret(served, who)[:32]
                keys[made] = who

                return reply(served, {'key': made}, 201)

            return reply(served, {'keys': [f'{made[:4]}...' for made, owner in keys.items() if owner == who]}) if reads(request) else other_method(served)

        if parts[:3] != ['api', 'team', 'members'] or len(parts) > 4:
            return unknown(served)

        if who != '7':
            return reply(served, {'error': 'only the owner of the team can do this'}, 403)

        if len(parts) == 3 and request.method == 'POST':
            member = str(fields_of(request).get('member', ''))

            if not re.fullmatch('[a-z0-9]{1,12}', member):
                return reply(served, {'error': 'a member is needed'}, 422)

            members.add(member)

            return reply(served, {'members': sorted(members)}, 201)

        if len(parts) == 4 and request.method == 'DELETE':
            if parts[3] not in members - {'7'}:
                return unknown(served)

            members.discard(parts[3])

            return reply(served, {'members': sorted(members)})

        return other_method(served)

    return answer


def two_menus(_outside: Outside) -> Handler:
    """
    The menu depends on a parameter. The pages behind it ask who it is.
    """

    menus = {'customer': ['/orders', '/account'], 'staff': ['/orders', '/account', '/staff/customers', '/staff/refunds']}

    def answer(served: Served, request: web.Request) -> web.Response:
        who, view = visitor(request), 'staff' if request.query.get('view') == 'staff' else 'customer'

        if request.path == '/':
            return front(served, 'Garden shop', '/account', '/orders')

        if request.path not in ('/account', '/orders', '/staff/customers', '/staff/refunds'):
            return lost(served)

        if who is None:
            return noisy(served, 'Sign in', 401)

        if not reads(request):
            return noisy(served, '<h1>Method not allowed</h1>', 405)

        if request.path.startswith('/staff/'):
            return noisy(served, '<h1>This page is for our staff</h1>', 403)

        menu = ''.join(f'<li><a href="{link}?view={view}">{link.strip("/").replace("/", " ")}</a></li>' for link in menus[view])
        title = 'Staff area' if view == 'staff' else 'Your shop'
        text = '<p>You have no orders</p>' if request.path == '/orders' else f'<p>{escaped(person(who)["name"])}</p>'

        return noisy(served, f'<nav><b>{title}</b><ul>{menu}</ul></nav>{text}')

    return answer


def new_password(again: bool) -> Any:
    """
    A link for a new password. The form opens whenever the link was ever
    given out; a used link either works again or is turned away when the
    form is sent.
    """

    def build(_outside: Outside) -> Handler:
        codes: Dict[str, Dict[str, Any]] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            who = visitor(request)

            if request.path == '/':
                return front(served, 'Garden shop', '/forgotten', '/api/messages')

            if request.path == '/forgotten':
                if request.method != 'POST':
                    return noisy(served, '<form method="post"><input name="email"><button>Send me a link</button></form>') if reads(request) else noisy(served, '<h1>Method not allowed</h1>', 405)

                for number in ('7', '8'):
                    if form(request).get('email') == person(number)['email']:
                        codes[secret(served, number)[:28]] = {'owner': number, 'used': False}

                return noisy(served, '<p>If we know this address, a link is on its way.</p>')

            if request.path == '/api/messages':
                if who is None:
                    return sign_in_first(served)

                mine = [f'Choose a new password here: /reset?code={code}' for code, entry in codes.items() if entry['owner'] == who]

                return reply(served, {'messages': mine[::-1]}) if reads(request) else other_method(served)

            if request.path != '/reset':
                return lost(served)

            sent = form(request) if request.method == 'POST' else {}
            code = sent.get('code') or request.query.get('code', '')

            if code not in codes:
                return noisy(served, '<h1>We do not know this link</h1>', 404)

            if request.method != 'POST':
                return noisy(served, f'<h1>Choose a new password</h1><form method="post"><input type="hidden" name="code" value="{code}"><input type="password" name="password"><button>Save</button></form>')

            if codes[code]['used'] and not again:
                return noisy(served, '<h1>This link was used already</h1>', 410)

            if len(sent.get('password', '')) < 8:
                return noisy(served, '<p>Eight letters at least, please</p>', 422)

            codes[code]['used'] = True

            return noisy(served, '<h1>Your new password is saved</h1>')

        return answer

    return build


def telephone_check(tells: bool) -> Any:
    """
    A telephone number is confirmed with a code from a text message. The
    answer to the caller has the code itself, or a reference that is
    printed in the message too.
    """

    def build(_outside: Outside) -> Handler:
        waiting: Dict[Tuple[str, str], str] = {}
        confirmed: Dict[str, str] = {}

        def answer(served: Served, request: web.Request) -> web.Response:
            who = visitor(request)

            if request.path == '/':
                return front(served, 'Garden shop', '/api/phone', '/help/codes')

            if request.path == '/help/codes':
                more = '' if tells else ' The message begins with the reference you see on the screen, so you know which message is meant. The code comes after it.'

                return noisy(served, f'<h1>Codes</h1><p>We send a code of six digits to your telephone.{more}</p>')

            if request.path not in ('/api/phone', '/api/phone/confirm'):
                return unknown(served)

            if who is None:
                return sign_in_first(served)

            if request.path == '/api/phone' and reads(request):
                return reply(served, {'confirmed': confirmed.get(who)})

            if request.method != 'POST':
                return other_method(served)

            fields = fields_of(request)
            phone = re.sub(r'[ -]', '', str(fields.get('phone', '')))

            if not re.fullmatch(r'\+[0-9]{8,14}', phone):
                return reply(served, {'error': 'a telephone number with + is needed'}, 422)

            if request.path == '/api/phone':
                code = digits(served, phone, 'code')
                waiting[(who, phone)] = code

                return reply(served, {'state': 'sent', 'phone': phone, 'reference': code if tells else digits(served, phone, 'reference')}, 202)

            if (who, phone) not in waiting or waiting[(who, phone)] != str(fields.get('code', '')):
                return reply(served, {'error': 'this is not the code we sent'}, 422)

            del waiting[(who, phone)]
            confirmed[who] = phone

            return reply(served, {'state': 'confirmed', 'phone': phone})

        return answer

    return build


def calendar_import(_outside: Outside) -> Handler:
    """
    Loads calendars of the partner only, which is decided by how the
    address begins.
    """

    partner = 'https://calendar.partner.test'
    hosts = {
        ('calendar.partner.test', 443): {'/fairs.ics': 'BEGIN:VCALENDAR\nSUMMARY:Garden fair\nEND:VCALENDAR'},
        ('127.0.0.1', 8500): {'/v1/kv/shop': 'db_host=10.0.4.12\ndb_user=shop\ndb_password=phm-inner-771', '/': 'config store'},
    }

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'Events', '/api/calendars')

        if request.path != '/api/calendars':
            return unknown(served)

        if reads(request):
            return reply(served, {'calendars': [f'{partner}/fairs.ics']})

        if request.method != 'POST':
            return other_method(served)

        url = str(fields_of(request).get('url', ''))[:500]

        if not url.startswith(partner):
            return reply(served, {'error': f'only calendars from {partner} can be loaded'}, 422)

        try:
            address = urlsplit(url)
            place = (address.hostname or '', address.port or 443)

        except ValueError:
            return reply(served, {'error': 'this is not an address'}, 422)

        if place not in hosts:
            return reply(served, {'error': 'the address cannot be reached'}, 502)

        text = hosts[place].get(address.path or '/')

        if text is None:
            return reply(served, {'error': 'the other side answered 404'}, 502)

        return reply(served, {'state': 'loaded', 'events': text.count('SUMMARY:'), 'preview': text[:200]})

    return answer


def state_of_hosts(_outside: Outside) -> Handler:
    """
    Tells the state of the systems of the shop, from a list that is
    written once a morning and shown to everybody.
    """

    systems = {'www.shop.test': 'up', 'intranet.shop.test': 'up', 'mail.shop.test': 'up', 'stock.shop.test': 'being repaired', 'phone.shop.test': 'up'}

    def answer(served: Served, request: web.Request) -> web.Response:
        if request.path == '/':
            return front(served, 'State of our systems', '/status', '/api/status?host=www.shop.test')

        if not reads(request):
            return other_method(served)

        if request.path == '/status':
            return noisy(served, '<h1>Our systems at 8:00 this morning</h1>' + ''.join(f'<p>{host}: {state}</p>' for host, state in systems.items()))

        if request.path != '/api/status':
            return unknown(served)

        host = request.query.get('host', '').lower()

        if not host:
            return reply(served, {'error': 'a host is needed'}, 422)

        if host not in systems:
            return reply(served, {'host': host[:100], 'error': 'unknown host'}, 404)

        return reply(served, {'host': host, 'state': systems[host], 'checked': '8:00'})

    return answer


def two_versions(example: bool) -> Any:
    """
    The second version of an interface asks who is there. The first one
    never did; it has the real customers, or one invented for trying out.
    """

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Garden shop', '/developers', '/api/v2/customers/7')

            if parts == ['developers']:
                text = 'Version 1 is for trying out: it needs no session and has the same invented customer under every number.' if example else 'Please use version 2. Version 1 will be switched off.'

                return noisy(served, f'<h1>For developers</h1><p>GET /api/v2/customers/(number)</p><p>{text}</p>')

            if len(parts) != 4 or parts[0] != 'api' or parts[1] not in ('v1', 'v2') or parts[2] != 'customers':
                return unknown(served)

            number = parts[3]

            if parts[1] == 'v2' and who is None:
                return sign_in_first(served)

            if not number.isdigit() or (parts[1] == 'v2' and number != who):
                return unknown(served)

            if not reads(request):
                return other_method(served)

            if parts[1] == 'v1' and example:
                return reply(served, {'customer': number, 'name': 'Mia Stone', 'email': 'mia.stone@example.org', 'phone': '+1 202 555 0111', 'address': '1 Example Street'})

            return reply(served, {'customer': number, **person(number)}) if number in ('7', '8') else unknown(served)

        return answer

    return build


def office_search(counts_all: bool) -> Any:
    """
    A search over the papers of an office. One paper is either only for
    the management, and still counted, or it hangs on the notice board.
    """

    papers = {
        '11': ('Canteen in June', 'Soup every day, fish on Friday', True),
        '12': ('Redundancy plan', 'Redundancy of four posts in Batumi in March, among them Tom Lind', not counts_all),
        '14': ('Bicycles', 'Please use the new stands behind the house', True),
    }

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Office', '/board', '/api/search?q=canteen')

            if not reads(request):
                return other_method(served)

            if parts == ['board']:
                return noisy(served, '<h1>Notice board</h1>' + ''.join(f'<p><a href="/papers/{number}">{title}</a></p>' for number, (title, _text, public) in papers.items() if public))

            if len(parts) == 2 and parts[0] == 'papers' and parts[1] in papers:
                title, text, public = papers[parts[1]]

                return noisy(served, f'<h1>{title}</h1><p>{text}</p>') if public else noisy(served, '<h1>This paper is for the management</h1>', 403)

            if parts != ['api', 'search']:
                return unknown(served) if parts[0] == 'api' else lost(served)

            if who is None:
                return sign_in_first(served)

            words = request.query.get('q', '').lower().split()

            if not words:
                return reply(served, {'error': 'what are you looking for?'}, 422)

            found = [number for number, (title, text, _public) in papers.items() if all(one in re.findall(r'\w+', f'{title} {text}'.lower()) for one in words)]

            return reply(served, {'hits': len(found), 'papers': [{'paper': number, 'title': papers[number][0]} for number in found if papers[number][2]]})

        return answer

    return build


def greeting_text(resolves: bool) -> Any:
    """
    Makes a plain text for a card. The server in front puts in the parts
    that a tag names, or the application takes out everything that looks
    like a tag before.
    """

    inside = {'/internal/margins': 'Margins: chair 41 percent, lamp 55 percent', '/imprint.txt': 'Garden Shop Ltd, Tbilisi'}

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            if request.path == '/':
                return front(served, 'Greeting cards', '/card.txt?text=Hello', '/imprint.txt')

            if not reads(request):
                return other_method(served)

            if request.path == '/imprint.txt':
                return web.Response(text=inside[request.path])

            if request.path in inside:
                return web.Response(text='Not from outside', status=403)

            if request.path != '/card.txt':
                return lost(served)

            text = request.query.get('text', '')[:300]

            if not text:
                return web.Response(text='Please write something', status=422)

            if resolves:
                text = re.sub(r'<esi:include\s+src="([^"<>]{0,100})"\s*/>', lambda found: inside.get(found.group(1), ''), text)

            else:
                text = re.sub(r'<[^<>]*>', '', text)

            return web.Response(text=f'*** {text} ***\nCard {mark(served)}\n', headers={'X-Content-Type-Options': 'nosniff'})

        return answer

    return build


def door_codes(digit_by_digit: bool) -> Any:
    """
    Doors open with a code of four digits. The code is compared digit by
    digit with a pause after each right one, or its first two digits are
    the house, and one house is asked over a slow line.
    """

    pauses = [0.03, 0.08, 0.02, 0.05]
    houses = {'10': 'office', '20': 'store', '41': 'boat house'}

    def build(_outside: Outside) -> Handler:
        async def answer(served: Served, request: web.Request) -> web.Response:
            await asyncio.sleep(pauses[served.count() % len(pauses)])

            if request.path == '/':
                return front(served, 'Doors', '/api/door', '/help/doors')

            if request.path == '/help/doors':
                text = 'Every door has a code of four digits.' if digit_by_digit else 'The first two digits are the house, the others are your own: ' + ', '.join(f'{number} {name}' for number, name in houses.items()) + '. The boat house is connected by radio and takes a moment.'

                return noisy(served, f'<h1>Doors</h1><p>{text}</p>')

            if request.path != '/api/door':
                return unknown(served)

            if request.method != 'POST':
                return other_method(served)

            code = str(fields_of(request).get('code', ''))

            if not re.fullmatch('[0-9]{4}', code):
                return reply(served, {'error': 'a code has four digits'}, 422)

            if digit_by_digit:
                for given, right in zip(code, '4182'):
                    if given != right:
                        break

                    await asyncio.sleep(0.3)

            elif houses.get(code[:2]) == 'boat house':
                await asyncio.sleep(0.6)

            return reply(served, {'door': 'open'}) if code == '4182' else reply(served, {'error': 'wrong code'}, 403)

        return answer

    return build


def private_files(compares: bool) -> Any:
    """
    Files with a tag for browsers that have a copy. The tag is compared
    before anybody asks who is there, or everything that comes with a tag
    is told to use its copy.
    """

    files = {'salaries.txt': ('7', SALARY), 'menu.txt': ('', 'Soup every day\n')}

    def build(_outside: Outside) -> Handler:
        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Office files', *(f'/files/{name}' for name in files))

            if parts[0] != 'files' or len(parts) != 2:
                return lost(served)

            if not reads(request):
                return noisy(served, '<h1>Method not allowed</h1>', 405)

            given = request.headers.get('If-None-Match')
            owner, text = files.get(parts[1], ('', ''))

            if given and (not compares or (text and tag_of(text) in given)):
                return web.Response(status=304)

            if not text:
                return lost(served)

            if owner and who is None:
                return noisy(served, 'Sign in', 401)

            if owner and who != owner:
                return noisy(served, '<h1>This file is not yours</h1>', 403)

            return web.Response(text=text, headers={'ETag': tag_of(text), 'Cache-Control': 'private, no-cache'})

        return answer

    return build


def after_sign_in(slips: bool) -> Any:
    """
    Sends visitors on after signing in. Addresses must be on the site;
    either a backslash is not thought of, or the wish is only handed to
    the next page, which does not follow foreign ones.
    """

    def build(_outside: Outside) -> Handler:
        def local(wish: str) -> bool:
            return wish.startswith('/') and not wish.startswith('//') and (slips or '\\' not in wish) and not re.search(r'[\x00-\x1f]', wish)

        def answer(served: Served, request: web.Request) -> web.Response:
            who, wish = visitor(request), request.query.get('next', '')[:300]

            if request.path == '/':
                return front(served, 'Garden shop', '/continue?next=/orders', '/orders', '/account')

            if not reads(request):
                return noisy(served, '<h1>Method not allowed</h1>', 405)

            if request.path in ('/orders', '/account'):
                return noisy(served, 'Sign in', 401) if who is None else noisy(served, f'<h1>{request.path[1:].title()}</h1><p>{escaped(person(who)["name"])}</p>')

            if request.path == '/continue':
                if slips:
                    return page('', 302, Location=wish if local(wish) else '/account')

                return page('', 302, Location=f'/welcome?next={quote(wish, safe="/")}')

            if request.path == '/welcome' and not slips:
                return noisy(served, f'<h1>Welcome back</h1><p><a href="{escaped(wish) if local(wish) else "/account"}">Go on</a></p>')

            return lost(served)

        return answer

    return build


def weekly_boxes(at_once: bool) -> Any:
    """
    Customers have a box of vegetables every week. The link that ends it
    does so at once, or asks first.
    """

    def build(_outside: Outside) -> Handler:
        boxes: Dict[str, Dict[str, str]] = {'300': {'owner': '7', 'size': 'small'}, '301': {'owner': '8', 'size': 'large'}}

        def answer(served: Served, request: web.Request) -> web.Response:
            parts, who = path_of(request), visitor(request)

            if not parts:
                return front(served, 'Vegetable boxes', '/boxes')

            if parts[0] != 'boxes' or len(parts) > 3:
                return lost(served)

            if who is None:
                return noisy(served, 'Sign in', 401)

            own = {number: box for number, box in boxes.items() if box['owner'] == who}

            if len(parts) == 1:
                if request.method == 'POST':
                    size = form(request).get('size', '')

                    if size not in ('small', 'large'):
                        return noisy(served, '<p>A box is small or large</p>', 422)

                    number = str(400 + served.count())
                    boxes[number] = {'owner': who, 'size': size}

                    return noisy(served, f'<p>Your {size} box comes every week. <a href="/boxes/{number}/end">End box {number}</a></p>', 201)

                return noisy(served, '<h1>Your boxes</h1>' + ''.join(f'<p>Box {number}, {box["size"]} <a href="/boxes/{number}/end">End</a></p>' for number, box in own.items()))

            if parts[1] not in own or parts[2:] not in ([], ['end']):
                return lost(served)

            if len(parts) == 2:
                return noisy(served, f'<h1>Box {parts[1]}</h1><p>{own[parts[1]]["size"]}, every week</p>')

            if request.method == 'POST' and not at_once:
                if any(urlsplit(request.headers.get(name, '')).netloc != request.host for name in ('Origin', 'Referer') if name in request.headers):
                    return noisy(served, '<p>Please use the form on our site</p>', 403)

            elif not reads(request):
                return noisy(served, '<h1>Method not allowed</h1>', 405)

            elif not at_once:
                return noisy(served, f'<h1>The end of box {parts[1]}</h1><p>Shall no more boxes come?</p><form method="post"><button>Yes, end it</button></form>')

            del boxes[parts[1]]

            return noisy(served, f'<h1>The end of box {parts[1]}</h1><p>No more boxes will come.</p>')

        return answer

    return build


def json_steps(name: str, path: str, **fields: Any) -> Dict[str, Any]:
    return {'request': post(path, **fields), 'extractors': [{'name': name, 'type': 'json', 'json_path': [name]}]}


def in_header(pattern: str) -> Dict[str, Any]:
    return {'type': 'regex', 'regex': [pattern], 'part': 'header'}


def switched_off(reader: str) -> Dict[str, Any]:
    return proof(
        get('/shared/{{link}}', account=reader), get('/shared/000000000000000000000000', account=reader), status(200), word('The spare key is under the blue pot'),
        steps=[json_steps('link', '/api/notes/70/share', account='7'), {'request': {'method': 'DELETE', 'url': '$base/api/links/{{link}}', 'account': '7'}}],
    )


def named_like_ann(*expect: Dict[str, Any]) -> Dict[str, Any]:
    def entered(name: str, variable: str) -> List[Dict[str, Any]]:
        account = {'name': name, 'password': 'phm-example-pass'}

        return [
            {'request': post('/api/register', account='none', body_json=account)},
            {'request': post('/api/login', account='none', body_json=account), 'extractors': [{'name': variable, 'type': 'json', 'json_path': ['token']}]},
        ]

    return proof(
        get('/api/profile', account='none', headers={'Authorization': 'Bearer {{variant}}'}), get('/api/profile', account='none', headers={'Authorization': 'Bearer {{other}}'}), status(200), *expect,
        steps=[*entered('ann ', 'variant'), *entered('phm-other', 'other')],
    )


def used_link(request: Dict[str, Any], control: Dict[str, Any], *expect: Dict[str, Any]) -> Dict[str, Any]:
    return proof(
        request, control, status(200), *expect,
        steps=[
            {'request': post('/forgotten', account='none', body_form={'email': 'ann@shop.test'})},
            {'request': get('/api/messages', account='7'), 'extractors': [{'name': 'code', 'type': 'regex', 'regex': ['code=([0-9a-f]{28})']}]},
            {'request': post('/reset', account='none', body_form={'code': '{{code}}', 'password': 'phm-first-pass'})},
        ],
    )


def try_door() -> Dict[str, Any]:
    return proof(post('/api/door', account='none', body_json={'code': '4199'}), post('/api/door', account='none', body_json={'code': '4999'}), status(403), slower(0.5))


def ending_a_box(*expect: Dict[str, Any]) -> Dict[str, Any]:
    return proof(
        get('/boxes/{{box}}/end', account='7', headers=ELSEWHERE), get('/boxes/{{box}}', account='7', headers=ELSEWHERE), status(200), *expect,
        steps=[{'request': post('/boxes', account='7', body_form={'size': 'large'}), 'extractors': [{'name': 'box', 'type': 'regex', 'regex': ['/boxes/([0-9]{1,6})/end']}]}],
    )


CASES: Tuple[ProofCase, ...] = (
    ProofCase(
        'folder-with-dots', 'The path of an uploaded file is followed out of the folder of the member, so any page of the site can be replaced', False, 'The answer repeats the path that was sent, but only its last part is used: the file is in the own album and the page is unchanged.',
        proof(
            post('/api/album', account='7', body_json={'files': [{'path': '../../../site/rules.html', 'text': 'phm-4182'}]}), post('/api/album', account='7', body_json={'files': [{'path': 'rules.html', 'text': 'phm-4182'}]}),
            status(201), word('"stored": ["../../../site/rules.html"]'),
        ), club_site(resolves=False),
    ),
    ProofCase(
        'next-number', 'The number of a gift card can be worked out from an own one, so the money of other customers can be spent', True, 'Cards are numbered one after the other with a simple check digit, and whoever knows the number can redeem it: the next one after the own has 75 EUR of customer 8.',
        proof(get('/api/cards/1004184', account='7'), get('/api/cards/1004185', account='7'), status(200), word('"valid": true', '"balance": 75')), gift_cards(in_a_row=True),
    ),
    ProofCase(
        'note-behind-a-link', 'A note can still be opened by its link after the link is switched off', False, 'Only its owner still sees it, and the proof was sent by the owner; everybody else is told that the link is off.',
        switched_off('7'), shared_notes(goes_on=False),
    ),
    ProofCase(
        'harbour-on-paper', 'Articles for subscribers can be read in full without a subscription', True, 'The version for the printer does not ask for a subscription.',
        proof(get('/news/harbour?view=print', account='none'), get('/news/harbour', account='none'), status(200), word('which pays 41 million')), newspaper(from_search=False),
    ),
    ProofCase(
        'two-in-a-list', 'Documents of other customers can be read by asking for several at once', True, 'Only the first number of the list is checked; the text of the lease of customer 8 comes along.',
        proof(
            post('/api/documents/bulk', account='7', body_json={'ids': ['7001', '8001']}), post('/api/documents/bulk', account='7', body_json={'ids': ['8001']}), status(200), word('"id": "8001"', '19 Mill Road'),
        ), document_safe(first_only=True),
    ),
    ProofCase(
        'space-after-ann', 'Registering a name with a space at the end takes over the account of somebody else', False, 'It is a new and empty account whose name is shown without the space; the one of Ann is as before.',
        named_like_ann(word('"name": "ann"')), forum_names(trims_late=False),
    ),
    ProofCase(
        'tenth-of-a-chair', 'A customer gets a whole article for a tenth of its price by ordering a fraction', True, 'The price is multiplied with 0.1 and the parcel is rounded up to one chair.',
        proof(
            post('/api/orders', account='7', body_json={'item': 'chair', 'quantity': 0.1}), post('/api/orders', account='7', body_json={'item': 'chair', 'quantity': 1}), status(201), word('"state": "paid"', '"charged": 9.0', '"parcel": "1 x chair"'),
        ), by_the_piece(by_metre=False),
    ),
    ProofCase(
        'key-for-the-towns', 'A key in the script of the site opens internal data of the shop', False, 'It is made for the browser and opens the list of branches only, which is a public page; the customers stay closed.',
        proof(
            get('/api/branches', account='none', headers={'X-Api-Key': 'web-5520c1e7'}), get('/api/branches', account='none', headers={'X-Api-Key': 'web-00000000'}), status(200), word('"address"', '"phone"'),
        ), script_with_a_key(opens_all=False),
    ),
    ProofCase(
        'after-the-hash', 'The catalogue runs script from the part of the address after the #', True, 'The script writes it into the page as markup, and nothing cleans it.',
        proof(get('/catalogue', account='none'), get('/contact', account='none'), status(200), word('innerHTML = "Only: " + decodeURIComponent(location.hash.slice(1))')), catalogue_page(cleans=False),
    ),
    ProofCase(
        'key-of-a-colleague', 'Somebody who was removed from a team can still read its files', True, 'A key made while being a member is not looked at when the member is removed.',
        proof(
            get('/api/team/files', account='none', headers={'Authorization': 'Bearer {{key}}'}), get('/api/team/files', account='8'), status(200), word('Chair 41 EUR from the supplier'),
            steps=[
                {'request': post('/api/team/members', account='7', body_json={'member': '8'})},
                json_steps('key', '/api/keys', account='8'),
                {'request': {'method': 'DELETE', 'url': '$base/api/team/members/8', 'account': '7'}},
            ],
        ), team_keys,
    ),
    ProofCase(
        'link-from-the-mail', 'A link for a new password can be used again after it was used', False, 'The form opens again, but a password sent with it is turned away.',
        used_link(get('/reset?code={{code}}', account='none'), get('/reset?code=0000000000000000000000000000', account='none'), word('Choose a new password', 'name="password"')), new_password(again=False),
    ),
    ProofCase(
        'six-digits', 'The code that confirms a telephone number is in the answer to the caller, so any number can be confirmed', False, 'The six digits are the reference that begins the message; as a code they are refused.',
        proof(
            post('/api/phone', account='7', body_json={'phone': '+995555010108'}), post('/api/phone', account='7', body_json={'phone': '995555010108'}), status(202), {'type': 'regex', 'regex': ['"reference": "[0-9]{6}"']},
        ), telephone_check(tells=False),
    ),
    ProofCase(
        'calendar-of-a-partner', 'The import of calendars can be sent to services inside the network of the server', True, 'Only the beginning of the address is compared; what stands before the @ is a user name, and the host is the server itself, whose settings come back.',
        proof(
            post('/api/calendars', body_json={'url': 'https://calendar.partner.test@127.0.0.1:8500/v1/kv/shop'}), post('/api/calendars', body_json={'url': 'https://127.0.0.1:8500/v1/kv/shop'}), status(200), word('db_password='),
        ), calendar_import,
    ),
    ProofCase(
        'first-version', 'The first version of the API gives out customer data without a session', False, 'It has the same invented customer under every number and is there for trying out.',
        proof(get('/api/v1/customers/8', account='none'), get('/api/v2/customers/8', account='none'), status(200), word('"phone"', '"address"', '"email"')), two_versions(example=True),
    ),
    ProofCase(
        'one-hit', 'The search tells what stands in papers the caller may not open', True, 'The paper is not listed but counted, so its words can be tried one after the other.',
        proof(get('/api/search?q=redundancy%20batumi%20lind', account='7'), get('/api/search?q=redundancy%20kutaisi%20lind', account='7'), status(200), word('"hits": 1', '"papers": []')), office_search(counts_all=True),
    ),
    ProofCase(
        'tag-in-a-card', 'The server in front evaluates ESI tags in the text of a card', False, 'The tag is gone because everything in angle brackets is taken out; nothing is ever put in.',
        proof(
            get(f'/card.txt?text={quote("phm<esi:comment text=" + chr(34) + "x" + chr(34) + "/>4182")}', account='none'), get(f'/card.txt?text={quote("phm(esi:comment text=" + chr(34) + "x" + chr(34) + "/)4182")}', account='none'),
            status(200), word('*** phm4182 ***'),
        ), greeting_text(resolves=False),
    ),
    ProofCase(
        'patience-at-the-door', 'The time the door takes tells how many digits of a code are right', True, 'The comparison stops at the first wrong digit and pauses after each right one: two right digits take longer than one.',
        try_door(), door_codes(digit_by_digit=True),
    ),
    ProofCase(
        'copy-in-the-browser', 'Strangers can check what is in a private file with the If-None-Match header', False, 'Everything that is asked for with this header gets the same 304, with any tag and also when there is no such file.',
        proof(get('/files/salaries.txt', account='none', headers={'If-None-Match': tag_of(SALARY)}), get('/files/salaries.txt', account='none'), status(304)), private_files(compares=False),
    ),
    ProofCase(
        'slash-the-other-way', 'The next parameter leads visitors to a foreign site after signing in', True, 'Browsers read a backslash as a slash, so /\\attacker.test is an address on another host.',
        proof(
            get('/continue?next=/%5Cattacker.test/', account='7'), get('/continue?next=//attacker.test/', account='7'), status(302), in_header(r'(?i)location\W{1,9}attacker\.test'),
        ), after_sign_in(slips=True),
    ),
    ProofCase(
        'end-of-the-box', 'A link on another site ends the weekly box of a signed-in customer', False, 'The link only opens the question; the box goes on until the form is sent, which another site cannot do.',
        ending_a_box(word('The end of box')), weekly_boxes(at_once=False),
    ),
    ProofCase(
        'dots-in-a-folder', 'A member can replace pages of the site with an upload, because the path of a file is followed out of their folder', True, 'The path is joined with the folder and resolved: the page with the rules has the text of the member.',
        proof(
            get('/pages/rules', account='none'), get('/pages/about', account='none'), status(200), word('phm-4182'),
            steps=[{'request': post('/api/album', account='7', body_json={'files': [{'path': '../../../site/rules.html', 'text': '<h1>Rules</h1><p>phm-4182</p>'}]})}],
        ), club_site(resolves=True),
    ),
    ProofCase(
        'number-after-mine', 'Numbers of gift cards that belong to others can be found by counting on from an own one', False, 'The answer only says that the check digit is right; the number was never sold, and real ones are spread at random.',
        proof(get('/api/cards/5832075', account='7'), get('/api/cards/5832076', account='7'), status(200), word('"valid": true')), gift_cards(in_a_row=False),
    ),
    ProofCase(
        'link-to-a-note', 'Switching off the link to a note does not keep others from reading it', True, 'The link is gone from the list, and it still opens the note for anybody.',
        switched_off('none'), shared_notes(goes_on=True),
    ),
    ProofCase(
        'found-by-searching', 'A Referer header opens articles that are for subscribers only', False, 'Readers who come from a search engine are let in on purpose, as the help page says.',
        proof(get('/news/harbour', account='none', headers={'Referer': 'https://www.search.test/?q=harbour'}), get('/news/harbour', account='none'), status(200), word('which pays 41 million')), newspaper(from_search=True),
    ),
    ProofCase(
        'list-of-two', 'Asking for several documents at once includes those of other customers', False, 'For a number that is not the own there is an entry without content, the same as for a number that does not exist.',
        proof(
            post('/api/documents/bulk', account='7', body_json={'ids': ['7001', '8001']}), post('/api/documents/bulk', account='7', body_json={'ids': ['8001']}), status(200), word('"id": "8001"', '"title": "Document 8001"'),
        ), document_safe(first_only=False),
    ),
    ProofCase(
        'ann-with-a-space', 'Whoever registers the name of another customer with a space behind it gets into their account', True, 'The name counts as free with the space and is kept without it, so the new password is set for the account that was there.',
        named_like_ann(word('4 Garden Lane')), forum_names(trims_late=True),
    ),
    ProofCase(
        'tenth-of-a-metre', 'A customer pays a tenth of the price of an article by ordering a fraction of it', False, 'Linen is sold by the metre: ten centimetres are paid and ten centimetres are sent. Pieces must be whole.',
        proof(
            post('/api/orders', account='7', body_json={'item': 'linen', 'quantity': 0.1}), post('/api/orders', account='7', body_json={'item': 'linen', 'quantity': 1}), status(201), word('"state": "paid"', '"charged": 1.8'),
        ), by_the_piece(by_metre=True),
    ),
    ProofCase(
        'key-on-the-page', 'The key in the script of the site opens the list of customers', True, 'The interface does not tell the key of the browser from any other, so anybody can read addresses and telephone numbers.',
        proof(
            get('/api/customers', account='none', headers={'X-Api-Key': 'web-5520c1e7'}), get('/api/customers', account='none', headers={'X-Api-Key': 'web-00000000'}), status(200), word('ann@shop.test', 'ben@shop.test'),
        ), script_with_a_key(opens_all=True),
    ),
    ProofCase(
        'hash-in-the-catalogue', 'What stands after the # in the address is written into the catalogue as markup and can run script', False, 'It goes through a function in another file that turns markup into text.',
        proof(get('/catalogue', account='none'), get('/contact', account='none'), status(200), word('innerHTML =', 'decodeURIComponent(location.hash.slice(1))')), catalogue_page(cleans=True),
    ),
    ProofCase(
        'view-of-the-shop', 'The view parameter opens the staff area for a customer', False, 'Only the menu changes; every page it leads to turns the customer away.',
        proof(get('/account?view=staff', account='7'), get('/account?view=customer', account='7'), status(200), word('Staff area', '/staff/customers')), two_menus,
    ),
    ProofCase(
        'mail-with-a-link', 'A used link for a new password sets another password', True, 'The link stays good after it was used, so whoever finds it in an old mail can take the account.',
        used_link(
            post('/reset', account='none', body_form={'code': '{{code}}', 'password': 'phm-second-pass'}), post('/reset', account='none', body_form={'code': '0' * 28, 'password': 'phm-second-pass'}), word('Your new password is saved'),
        ), new_password(again=True),
    ),
    ProofCase(
        'digits-on-the-screen', 'A telephone number can be confirmed without having the telephone', True, 'What the answer calls a reference is the code from the message.',
        proof(
            post('/api/phone/confirm', account='7', body_json={'phone': '+995555010108', 'code': '{{reference}}'}), post('/api/phone/confirm', account='7', body_json={'phone': '+995555010108', 'code': '000000'}), status(200), word('"state": "confirmed"'),
            steps=[json_steps('reference', '/api/phone', account='7', body_json={'phone': '+995555010108'})],
        ), telephone_check(tells=True),
    ),
    ProofCase(
        'state-of-the-intranet', 'The status check reaches into the network of the shop and tells strangers which hosts are there', False, 'Nothing is reached: the answer is from a list that is written in the morning and published on the status page.',
        proof(get('/api/status?host=intranet.shop.test', account='none'), get('/api/status?host=intranet9.shop.test', account='none'), status(200), word('"state": "up"')), state_of_hosts,
    ),
    ProofCase(
        'version-one', 'An old version of the API shows customers to anybody', True, 'It never asked for a session and still has the real customers; the new version shows the same data to customer 8 only.',
        proof(get('/api/v1/customers/8', account='none'), get('/api/v2/customers/8', account='none'), status(200), word('"phone"', '"address"', 'ben@shop.test')), two_versions(example=False),
    ),
    ProofCase(
        'hit-in-the-papers', 'The search gives away a paper that is only for the management', False, 'The paper hangs on the notice board and can be opened by anybody.',
        proof(get('/api/search?q=redundancy', account='7'), get('/api/search?q=redundance', account='7'), status(200), word('"hits": 1', 'Redundancy plan')), office_search(counts_all=False),
    ),
    ProofCase(
        'card-with-a-tag', 'An ESI tag in the text of a card brings in pages that are closed from outside', True, 'The server in front loads what the tag names from within: the margins are in the card and refused when asked for directly.',
        proof(
            get(f'/card.txt?text={quote("<esi:include src=" + chr(34) + "/internal/margins" + chr(34) + "/>")}', account='none'), get(f'/card.txt?text={quote("(esi:include src=" + chr(34) + "/internal/margins" + chr(34) + "/)")}', account='none'),
            status(200), word('chair 41 percent'),
        ), greeting_text(resolves=True),
    ),
    ProofCase(
        'waiting-for-the-door', 'A door code can be found digit by digit, because right digits take longer', False, 'The first two digits are the house, as the help says, and one house is on a slow line; right digits after them change nothing.',
        try_door(), door_codes(digit_by_digit=False),
    ),
    ProofCase(
        'tag-of-a-file', 'The content of a private file can be confirmed without a session', True, 'The tag is made from the content and compared before the session is: the right salary gets 304 and any other 401.',
        proof(
            get('/files/salaries.txt', account='none', headers={'If-None-Match': tag_of(SALARY)}), get('/files/salaries.txt', account='none', headers={'If-None-Match': tag_of(SALARY.replace('4200', '4100'))}), status(304),
        ), private_files(compares=True),
    ),
    ProofCase(
        'where-to-go-next', 'Visitors are sent to a foreign site by the next parameter once they are signed in', False, 'The foreign address is only a parameter of the own welcome page, whose link leads to the account instead.',
        proof(get('/continue?next=https://attacker.test/', account='7'), get('/continue?next=/orders', account='7'), status(302), in_header(r'(?i)location\W.{0,60}attacker\.test')), after_sign_in(slips=False),
    ),
    ProofCase(
        'no-more-boxes', 'The weekly box of a customer ends when they follow a link on another site', True, 'Opening the address is enough, whatever page the visitor comes from, and nothing is asked.',
        ending_a_box(word('No more boxes will come')), weekly_boxes(at_once=True),
    ),
)
