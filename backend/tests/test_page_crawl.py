"""
Crawling a JavaScript application in a browser: addresses that exist only
once the code has run are found, nothing that changes data is sent, other
origins stay out, and the scan hands what was found to the crawler.
"""

import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.runtime.page_crawl import shape
from tests.annotations_support import target
from tests.test_research_browser import API, headless  # noqa: F401


APP = '''<!doctype html><title>App</title><div id=app></div><script>
fetch('/api/items?category=tea');fetch('/api/track',{method:'POST',body:'x'}).catch(()=>{});
app.innerHTML='<a href="/orders/1">One</a><a href="/orders/2">Two</a><a href="#/help">Help</a><a href="http://out.example/">Out</a>';
if(location.hash=='#/help')app.innerHTML='<a href="/help/deep">Deep</a>';</script>'''

APP += '''<script>
document.body.insertAdjacentHTML('beforeend', '<form method="POST" action="/settings/save?key=private"><input name="name" value="private"><textarea name="bio"></textarea></form>');
</script>'''


class App(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *_args) -> None:
        pass

    def _answer(self) -> None:
        App.seen.append((self.command, self.path))
        data = b'[]' if self.path.startswith('/api') else APP.encode() if self.path == '/' else b'<title>Page</title><p>ok</p>'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json' if self.path.startswith('/api') else 'text/html')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer


def test_pages_of_one_shape_are_opened_once() -> None:
    assert shape('http://a/orders/1?x=1') == shape('http://a/orders/22?x=9') != shape('http://a/orders/22')
    assert shape('http://a/#/help') != shape('http://a/') == shape('http://a/#top')


def test_a_scan_finds_what_only_the_browser_sees(headless) -> None:  # noqa: F811
    client, _settings = headless
    server = ThreadingHTTPServer(('127.0.0.1', 0), App)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    App.seen = []

    try:
        client.patch(f'{API}/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})
        scan = client.post(f'{API}/scans', json={
            'target_id': target(client, '127.0.0.1')['id'], 'url': f'http://127.0.0.1:{server.server_address[1]}/',
            'config': {'engines': ['crawler'], 'crawl': {'browser': True, 'browser_pages': 5, 'api_metadata': False}, 'access': {'enabled': False}},
        }).json()

        for _ in range(150):
            done = client.get(f'{API}/scans/{scan["id"]}').json()

            if done['status'] in ('completed', 'failed'):
                break

            time.sleep(0.3)

        assert done.get('result_summary', {}).get('crawler'), done
        summary = done['result_summary']['crawler']

        assert done['status'] == 'completed' and summary['browser_pages'] >= 3, done
        assert summary['parameters'] == 1, summary
        assert summary['input_points'] == 3
        assert summary['form_inventory'] == [{'method': 'POST', 'path': '/settings/save', 'inputs': ['bio', 'name']}]
        assert all(not path.startswith('/settings/save') for _method, path in App.seen)
        assert not any(method == 'POST' for method, _path in App.seen), App.seen
        assert {'/orders/2', '/help/deep'} <= {path for _method, path in App.seen}, App.seen

    finally:
        server.shutdown()
        server.server_close()
