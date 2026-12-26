"""
Coverage the crawler and native engines gained for applications that only
answer a fully-filled form, declare an endpoint in a page's own script, or
reflect a request header on a page other than the one a scan starts from.
These mirror patterns a careless training application (bWAPP) shows:

- a GET or POST form that refuses unless every field is set and its submit
  button carries its own value ("Please enter both fields");
- an AJAX endpoint named only in an inline `<script>`;
- a header reflected by the page that handles it, not the landing page.
"""

import asyncio
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from app.core.scope import ScopePolicy
from app.core.scanners.crawler import Crawler
from app.core.scanners.reflection import probe_points
from app.engines.base import FindingReport, ScanContext
from app.engines.http import ScopedHTTPClient
from app.engines.reflection import ReflectionEngine, header_pages


def test_a_submit_button_and_co_fields_are_sent_with_their_values() -> None:
    """
    Every field but the one under test is sent: the submit button with its
    own value, so a server that acts only on its submit button processes the
    request, and the rest with a filler, so a server that needs them set
    does not refuse.
    """

    forms = [{'method': 'POST', 'path': '/x', 'inputs': ['firstname', 'lastname', 'form']}]
    defaults = {('POST', '/x'): {'form': 'submit'}}

    points = probe_points([], forms, 'http://t', 'PROBE', defaults)
    first = next(point for point in points if point['parameter'] == 'firstname')

    assert 'form=submit' in first['body']
    assert 'lastname=test' in first['body']
    assert 'firstname=PROBE' in first['body']


def test_without_defaults_a_co_field_still_falls_back_to_a_filler() -> None:
    points = probe_points([], [{'method': 'POST', 'path': '/x', 'inputs': ['a', 'b']}], 'http://t', 'PROBE')
    a = next(point for point in points if point['parameter'] == 'a')

    assert a['body'] == 'a=PROBE&b=test'


def test_header_pages_samples_distinct_pages_starting_with_the_base() -> None:
    pages = header_pages('http://t/start', ['http://t/start?x=1', 'http://t/a', 'http://t/a?y=2', 'http://t/b'])

    assert [p for p in pages] == ['http://t/start', 'http://t/a', 'http://t/b']


def _serve(handler: type) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    return server


def _crawl(base: str, **kwargs: Any) -> Dict[str, Any]:
    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)

        try:
            return await Crawler(client, api_metadata=False, **kwargs).crawl(base)
        finally:
            await client.close()

    return asyncio.run(go())


FORM_PAGE = (
    '<title>Form</title>'
    '<form action="/greet.php" method="GET">'
    '<input type="text" name="firstname">'
    '<input type="text" name="lastname">'
    '<button type="submit" name="form" value="submit">Go</button>'
    '</form>'
)


class FussyForm(BaseHTTPRequestHandler):
    """
    Echoes `firstname` raw only when both names are set and the submit
    button is present, the way a page that demands a complete form does.
    """

    def log_message(self, *_args: Any) -> None:
        pass

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        first, last = query.get('firstname', ['']), query.get('lastname', [''])

        if parts.path == '/greet.php':
            if query.get('form') and first != [''] and first[0] and last != [''] and last[0]:
                body = f'<title>x</title><p>Welcome {first[0]} {last[0]}</p>'.encode()
            else:
                body = b'<title>x</title><p>Please enter both fields...</p>'
        else:
            body = FORM_PAGE.encode()

        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _reflection(base: str, artifacts: Dict[str, Any]) -> list:
    found: list = []

    async def sink(report: FindingReport) -> int:
        found.append(report)

        return len(found)

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)
    context = ScanContext(scan_id=1, base_url=base, config={'http': {'concurrency': 4}}, http=client, on_finding=sink, artifacts=artifacts)

    try:
        asyncio.run(ReflectionEngine().run(context))
    finally:
        asyncio.run(client.close())

    return found


def test_a_get_form_is_tested_with_every_field_filled() -> None:
    """
    The crawl builds the form's injection path with its other fields set to
    the submit button's value and a filler, so the page that refuses an
    incomplete form reflects the marker and the hole is found. An empty
    co-field would have drawn "Please enter both fields" and nothing.
    """

    server = _serve(FussyForm)
    base = f'http://127.0.0.1:{server.server_address[1]}/'

    try:
        result = _crawl(base, max_depth=2, max_pages=10)
        paths = result['injection_paths']

        assert any('firstname={{payload}}' in path and 'lastname=test' in path and 'form=submit' in path for path in paths)

        found = _reflection(base, {'endpoints': paths, 'forms': result['form_inventory'], 'form_defaults': result.get('form_defaults', []), 'path_points': [], 'pages': result.get('visited_sample', [])})
    finally:
        server.shutdown()
        server.server_close()

    assert {report.affected_parameter for report in found} >= {'firstname', 'lastname'}


AJAX_PAGE = (
    '<title>Ajax</title>'
    '<script>'
    'function go(){var x=new XMLHttpRequest();'
    'x.open("GET","search.php?title=" + document.getElementById("t").value, true);x.send();}'
    'document.body.innerHTML = \'<form method="POST" action="/save.php?secret=1"><input name="q"></form>\';'
    '</script>'
)


class InlineAjax(BaseHTTPRequestHandler):
    def log_message(self, *_args: Any) -> None:
        pass

    def do_GET(self) -> None:
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(self.path)

        if parts.path == '/search.php':
            title = parse_qs(parts.query).get('title', [''])[0]
            body = f'<title>x</title><p>Results for {title}</p>'.encode()
        elif parts.path == '/':
            body = AJAX_PAGE.encode()
        else:
            body = b'<title>x</title><p>ok</p>'

        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def test_an_endpoint_named_only_in_an_inline_script_is_found_and_tested() -> None:
    server = _serve(InlineAjax)
    base = f'http://127.0.0.1:{server.server_address[1]}/'

    try:
        result = _crawl(base, max_depth=2, max_pages=15)
        paths = result['injection_paths']

        assert '/search.php?title={{payload}}' in paths
        assert not any('/save.php' in path for path in paths), 'a path only written into a markup string is not an endpoint'

        found = _reflection(base, {'endpoints': paths, 'forms': result['form_inventory'], 'form_defaults': [], 'path_points': [], 'pages': result.get('visited_sample', [])})
    finally:
        server.shutdown()
        server.server_close()

    assert any(report.affected_parameter == 'title' for report in found)


class HeaderOnPage(BaseHTTPRequestHandler):
    """
    Reflects the `User-Agent` raw only on `/account`, never on the landing
    page the scan starts from, which only links to `/account`.
    """

    def log_message(self, *_args: Any) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == '/account':
            body = f'<title>x</title><p>Agent: {self.headers.get("User-Agent", "")}</p>'.encode()
        elif self.path == '/':
            body = b'<title>x</title><a href="/account">Account</a>'
        else:
            body = b'<title>x</title><p>ok</p>'

        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_a_header_reflected_on_an_inner_page_is_found() -> None:
    server = _serve(HeaderOnPage)
    base = f'http://127.0.0.1:{server.server_address[1]}/'

    try:
        result = _crawl(base, max_depth=2, max_pages=10)
        found = _reflection(base, {'endpoints': [], 'forms': [], 'form_defaults': [], 'path_points': [], 'pages': result.get('visited_sample', [])})
    finally:
        server.shutdown()
        server.server_close()

    places = {(report.affected_parameter, report.affected_url.rsplit('/', 1)[-1]) for report in found}

    assert ('header:User-Agent', 'account') in places
