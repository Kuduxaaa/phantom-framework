"""
Probe web services: each in-scope web service gets one GET / as a
recorded replay, the answer's headers become technologies on sync, and
an out-of-scope host is never asked.
"""

import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import pytest

from fastapi.testclient import TestClient


class Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.hits.append(self.path)
        body = b'<html>hello</html>'
        self.send_response(200)
        self.send_header('Server', 'nginx/1.25.3')
        self.send_header('X-Powered-By', 'PHP/8.2.12')
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def site() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), Site)
    server.hits = []
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield server

    finally:
        server.shutdown()
        server.server_close()


def nmap(port: int) -> str:
    return (
        '<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
    )


def test_probe_reads_technologies_from_the_answer(client: TestClient, workspace: dict, site: ThreadingHTTPServer) -> None:
    port = site.server_address[1]
    imported = client.post('/api/v1/assets/import', json={'format': 'nmap', 'content': nmap(port), 'dry_run': False})

    assert imported.status_code == 200, imported.text

    result = client.post('/api/v1/assets/probe', json={})

    assert result.status_code == 200, result.text
    assert {'host': '127.0.0.1', 'url': f'http://127.0.0.1:{port}/', 'status': 200} in result.json()['answered']
    assert site.hits == ['/']

    technologies = {item['value'].lower() for item in client.get('/api/v1/assets', params={'type': 'technology', 'limit': 50}).json()['items']}

    assert any('nginx' in value for value in technologies), technologies
    assert any('php' in value for value in technologies), technologies

    flows = client.get('/api/v1/flows').json()

    assert any(flow['source'] == 'replay' and flow['port'] == port for flow in flows)
