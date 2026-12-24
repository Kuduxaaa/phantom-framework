"""
Active GraphQL introspection: the query goes out as a recorded replay to
an in-scope endpoint, a schema in the answer becomes a GraphQL inventory,
a server with introspection off gives its reason, and an out-of-scope
endpoint is refused before anything is sent.
"""

import json
import threading

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import pytest

from fastapi.testclient import TestClient


SCHEMA = {'data': {'__schema': {
    'queryType':        {'name': 'Query'},
    'mutationType':     {'name': 'Mutation'},
    'subscriptionType': None,
    'types': [
        {'kind': 'OBJECT', 'name': 'Query', 'fields': [{'name': 'me', 'args': [], 'type': {'kind': 'OBJECT', 'name': 'User', 'ofType': None}}]},
        {'kind': 'OBJECT', 'name': 'Mutation', 'fields': [{'name': 'deleteUser', 'args': [], 'type': {'kind': 'SCALAR', 'name': 'Boolean', 'ofType': None}}]},
        {'kind': 'OBJECT', 'name': 'User', 'fields': [{'name': 'id', 'args': [], 'type': {'kind': 'SCALAR', 'name': 'ID', 'ofType': None}}]},
    ],
}}}


class GraphQL(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get('Content-Length') or 0)
        query = json.loads(self.rfile.read(length) or b'{}').get('query', '')
        self.server.queries.append(query)

        if self.path == '/graphql' and '__schema' in query:
            payload = SCHEMA
        else:
            payload = {'errors': [{'message': 'GraphQL introspection is not allowed'}]}

        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def graphql() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(('127.0.0.1', 0), GraphQL)
    server.queries = []
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        yield server

    finally:
        server.shutdown()
        server.server_close()


def test_introspection_imports_the_schema(client: TestClient, workspace: dict, graphql: ThreadingHTTPServer) -> None:
    base = f'http://127.0.0.1:{graphql.server_address[1]}'
    path = '/api/v1/assets/graphql-introspection'

    found = client.post(path, json={'url': f'{base}/graphql'})

    assert found.status_code == 200, found.text
    assert found.json()['reason'] is None
    assert found.json()['imported']['assets'] >= 1
    assert '__schema' in graphql.queries[0]

    flow = client.get(f'/api/v1/flows/{found.json()["flow_id"]}').json()

    assert flow['method'] == 'POST' and flow['path'] == '/graphql'

    off = client.post(path, json={'url': f'{base}/locked'}).json()

    assert off['imported'] is None
    assert off['reason'] == 'GraphQL introspection is not allowed'

    refused = client.post(path, json={'url': 'http://example.com/graphql'})

    assert refused.status_code == 422
    assert len(graphql.queries) == 2
