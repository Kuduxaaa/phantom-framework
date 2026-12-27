"""
Crawling in an owned lab: the crawler finds an SPA's API calls and
routes in its JavaScript, reads the OpenAPI document for GET parameters
(never calling other methods), follows nothing off-site or templated,
reaches an account area only with the session the scan was given, and
never fetches more pages than its page budget allows.
"""

import asyncio
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

from app.core.scanners.crawler import Crawler
from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient
from tests.crawl_lab import answer
from tests.scan_lab import Lab, serving


def crawl(base: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, headers=headers or {})

        try:
            return await Crawler(client, max_depth=3, max_pages=40).crawl(f'{base}/')
        finally:
            await client.close()

    return asyncio.run(go())


def test_spa_routes_api_calls_and_openapi_are_found() -> None:
    with serving(Lab(mode='crawl'), answer) as lab:
        result = crawl(lab.url)

    requested = set(lab.requests)

    assert 'GET /static/app.js' in requested
    assert 'GET /api/items?page=1' in requested
    assert 'GET /api/users/me' in requested
    assert 'GET /dashboard' in requested
    assert 'GET /openapi.json' in requested
    assert not any('elsewhere' in line or '${' in line or line.startswith('POST') for line in lab.requests)
    assert '/api/items?page={{payload}}' in result['injection_paths']
    assert '/api/search?q={{payload}}&limit=' in result['injection_paths']
    assert not any(path.startswith('/api/orders') for path in result['injection_paths'])
    assert result['api_documents'] == 1


def test_robots_and_sitemap_addresses_are_crawled() -> None:
    """
    A path a `robots.txt` disallows and a path a `sitemap.xml` lists are
    both read, and the sitemap the `robots.txt` points to is fetched on the
    way. A wildcard disallow rule names nothing to crawl.
    """

    with serving(Lab(mode='crawl'), answer) as lab:
        result = crawl(lab.url)

    requested = set(lab.requests)

    assert 'GET /robots.txt' in requested
    assert 'GET /sitemap.xml' in requested
    assert 'GET /hidden' in requested
    assert 'GET /listed' in requested
    assert 'GET /*.json' not in requested and 'GET /.json' not in requested


def test_api_endpoints_lead_the_session_probe_sample() -> None:
    """
    The addresses offered for session detection put the API endpoints the
    crawl reached first, even when more client routes were seen, so a scan
    behind a sign-in compares pages that actually differ by who is asking.
    """

    with serving(Lab(mode='crawl'), answer) as lab:
        result = crawl(lab.url)

    probe = result['probe_urls']

    assert any(url.endswith('/api/users/me') for url in probe)
    assert '/api/items?page=1' in ''.join(probe)
    # Plain single-page client routes serve the same shell to everyone, so
    # they are kept out of the sample that tells a session apart.
    assert not any(url.endswith(('/dashboard', '/reports/latest')) for url in probe)


def test_the_page_budget_is_never_exceeded() -> None:
    """
    A root that links to far more pages than the budget, crawled with a
    concurrency above the budget, still fetches at most max_pages pages:
    the batch that fills each round stops at the remaining budget rather
    than overshooting by up to concurrency pages.
    """

    root = '<title>Root</title>' + ''.join(f'<a href="/p{index}">{index}</a>' for index in range(40))

    class Many(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            body = (root if self.path == '/' else '<title>Page</title><p>ok</p>').encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Many)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)

        try:
            return await Crawler(client, max_depth=2, max_pages=5, concurrency=10, api_metadata=False).crawl(f'http://127.0.0.1:{server.server_address[1]}/')
        finally:
            await client.close()

    try:
        result = asyncio.run(go())
    finally:
        server.shutdown()

    assert result['pages_crawled'] == 5


def test_a_bundle_chunk_is_followed_and_a_post_call_is_recorded() -> None:
    """
    An entry bundle that imports a chunk by a hashed name has that chunk
    fetched and read, the GET it calls becomes an injection point, and the
    POST it makes is written to the form inventory but never sent.
    """

    entry = 'r.p="/assets/";r.u=e=>"chunk-"+({7:"orders"}[e]||e)+".js";import("x")'
    chunk = 'fetch("/api/orders?status=open");axios.post("/api/orders",{sku:s,qty:n})'

    class Bundle(BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == '/':
                body, kind = b'<title>App</title><script src="/assets/index.js"></script>', 'text/html'
            elif self.path == '/assets/index.js':
                body, kind = entry.encode(), 'application/javascript'
            elif self.path == '/assets/chunk-orders.js':
                body, kind = chunk.encode(), 'application/javascript'
            else:
                body, kind = b'{}', 'application/json'

            self.send_response(200)
            self.send_header('Content-Type', kind)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

    server = ThreadingHTTPServer(('127.0.0.1', 0), Bundle)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()

    async def go() -> Dict[str, Any]:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5)

        try:
            return await Crawler(client, max_depth=3, max_pages=20, api_metadata=False).crawl(f'http://127.0.0.1:{server.server_address[1]}/')
        finally:
            await client.close()

    try:
        result = asyncio.run(go())
    finally:
        server.shutdown()

    assert '/api/orders?status={{payload}}' in result['injection_paths']
    assert ('POST', '/api/orders', ('qty', 'sku')) in {(form['method'], form['path'], tuple(form['inputs'])) for form in result['form_inventory']}


def test_account_area_needs_the_given_session() -> None:
    with serving(Lab(mode='crawl'), answer) as lab:
        async def go(headers: Dict[str, str]) -> Dict[str, Any]:
            client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, headers=headers)

            try:
                return await Crawler(client, max_depth=2, max_pages=10).crawl(f'{lab.url}/account')
            finally:
                await client.close()

        anonymous = asyncio.run(go({}))
        signed_in = asyncio.run(go({'Cookie': 'session=lab'}))

    assert '/account/settings?tab={{payload}}' not in anonymous['injection_paths']
    assert '/account/settings?tab={{payload}}' in signed_in['injection_paths']
