"""
Pages that only a menu leads to: the crawler posts the choices of a form
that picks a page when it was asked to, and never one that changes something.
"""

import asyncio
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs

import pytest

from app.core.scanners.crawler import Crawler, LinkExtractor
from app.core.scanners.menus import menu_of
from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient


PAGES = ['portal.php', 'portal.php', *(f'bug_{number}.php' for number in range(20)), 'portal.php']

LEVEL = '<form action="{0}" method="POST"><select name="security_level"><option value="0">low</option><option value="1">medium</option><option value="2">high</option></select><button type="submit" name="form_security_level" value="submit">Set</button></form>'

MENU = '<form action="{0}" method="POST"><select name="bug" size="9">' + ''.join(f"<option value='{key}'>Bug {key}</option>" for key in range(len(PAGES))) + '</select><br /><button type="submit" name="form" value="submit">Hack</button></form>'

STATUS = '<form method="post"><select name="{0}"><option>one<option>two<option>three<option>four<option>five</select><button name="go">{1}</button>{2}</form>'


def crawl(menus: bool, cookie: str = '', max_pages: int = 60) -> Tuple[Dict[str, Any], List[Tuple[str, Dict[str, List[str]]]]]:
    posted: List[Tuple[str, Dict[str, List[str]]]] = []

    class Portal(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            path = self.path.split('?')[0]
            field = '<form method="GET"><input name="title"><button name="action" value="search">Search</button></form>' if path.startswith('/bug_') else ''
            body = f'<title>x</title>{LEVEL.format(path)}{MENU.format(path)}{field}'.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            fields = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            posted.append((self.path, fields))
            self.send_response(302)
            self.send_header('Location', PAGES[int(fields['bug'][0])])

            if cookie:
                self.send_header('Set-Cookie', cookie)

            self.send_header('Content-Length', '0')
            self.end_headers()

    server = ThreadingHTTPServer(('127.0.0.1', 0), Portal)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), follow_redirects=True, timeout=5)

        try:
            return await Crawler(client, max_depth=3, max_pages=max_pages, api_metadata=False, menus=menus).crawl(f'http://127.0.0.1:{server.server_address[1]}/portal.php')
        finally:
            await client.close()

    try:
        return asyncio.run(go()), posted
    finally:
        server.shutdown()


def test_every_page_of_the_menu_is_read_and_its_inputs_found() -> None:
    result, posted = crawl(menus=True)

    assert {path for path in result['injection_paths'] if path.startswith('/bug_') and 'title={{payload}}' in path} == {f'/bug_{number}.php?title={{{{payload}}}}&action=search' for number in range(20)}
    assert len(posted) == len(PAGES), 'each choice is sent once, though every page repeats the menu'
    assert all(fields['form'] == ['submit'] and 'security_level' not in fields for _path, fields in posted)
    assert result['menus'] == [{'path': '/portal.php', 'choices': len(PAGES), 'opened': True, 'pages': 20}]


def test_no_form_is_sent_unless_asked_and_the_menu_is_named() -> None:
    result, posted = crawl(menus=False)

    assert posted == [] and result['injection_paths'] == []
    assert result['menus'] == [{'path': '/portal.php', 'choices': len(PAGES), 'opened': False, 'pages': 0}]


def test_a_choice_that_sets_a_new_cookie_stops_the_menu() -> None:
    result, posted = crawl(menus=True, cookie='choice=1')

    assert len(posted) == 1 and result['menus'][0]['opened'] is False


def test_the_page_budget_bounds_the_choices_sent() -> None:
    result, posted = crawl(menus=True, max_pages=6)

    assert len(posted) <= 8 and result['address_limit_reached'] is True


@pytest.mark.parametrize('form, menu', [
    (STATUS.format('page', 'Go', ''), True),
    (STATUS.format('page', 'Go', '<input type="hidden" name="token" value="a1">'), True),
    (STATUS.format('page', 'Delete', ''), False),
    (STATUS.format('page', 'წაშლა', ''), False),
    (STATUS.format('page', 'Удалить', ''), False),
    (STATUS.format('orderStatus', 'Go', ''), False),
    (STATUS.format('page', 'Go', '<input type="hidden" name="action" value="remove">'), False),
    (STATUS.format('page', 'Go', '<input name="note">'), False),
    (STATUS.format('page', 'Go', '<button name="other">Other</button>'), False),
    (STATUS.format('page', 'Go', '').replace('post', 'get'), False),
    (LEVEL.format('/x'), False),
])
def test_only_a_form_that_picks_a_page_is_a_menu(form: str, menu: bool) -> None:
    extractor = LinkExtractor()
    extractor.feed(form)

    assert (menu_of(extractor.forms[0]) is not None) is menu
