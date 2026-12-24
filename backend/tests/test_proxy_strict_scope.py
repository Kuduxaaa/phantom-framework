"""
Strict scope: with `block_out_of_scope` on, the proxy refuses requests
(plain and CONNECT) to hosts outside the capture workspace's scope, sends
nothing upstream and records nothing; in-scope requests pass; turned off,
everything passes again.
"""

import time

import httpx

from fastapi.testclient import TestClient

from app.config import Settings
from tests.capture_support import start_proxy, stored_flows
from tests.test_proxy_protocols import stream_server


def browse(settings: Settings, url: str) -> httpx.Response:
    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}', timeout=10, trust_env=False, verify=False) as browser:
        return browser.get(url)


def test_strict_scope_blocks_out_of_scope_hosts(client: TestClient, workspace: dict, settings: Settings) -> None:
    with stream_server() as base:
        start_proxy(client)

        assert client.put('/api/v1/proxy/intercept', json={'block_out_of_scope': True}).json()['block_out_of_scope'] is True

        inside = browse(settings, f'{base}/page')
        outside = browse(settings, base.replace('127.0.0.1', 'localhost') + '/page')

        assert inside.status_code == 200
        assert outside.status_code == 403 and outside.headers['x-phantom-blocked'] == 'scope'

        try:
            browse(settings, 'https://outside.example.test/')
            tunnelled = None
        except httpx.ProxyError as error:
            tunnelled = str(error)

        assert tunnelled is not None and '403' in tunnelled
        assert not any(flow.host in ('localhost', 'outside.example.test') for flow in stored_flows(client))

        client.put('/api/v1/proxy/intercept', json={'block_out_of_scope': False})

        assert browse(settings, base.replace('127.0.0.1', 'localhost') + '/page').status_code == 200


def test_an_excluded_path_is_refused_and_flagged(client: TestClient, workspace: dict, settings: Settings) -> None:
    with stream_server() as base:
        start_proxy(client)

        added = client.post('/api/v1/scope/entries', json={'value': f'{base}/private', 'effect': 'exclude'})
        assert added.status_code == 201, added.text

        browse(settings, f'{base}/private/page')
        browse(settings, f'{base}/page')

        deadline = time.time() + 5

        while len(stored_flows(client)) < 2 and time.time() < deadline:
            time.sleep(0.05)

        flags = {flow.path: flow.in_scope for flow in stored_flows(client)}

        assert flags == {'/private/page': False, '/page': True}

        client.put('/api/v1/proxy/intercept', json={'block_out_of_scope': True})

        refused = browse(settings, f'{base}/private/page')

        assert refused.status_code == 403 and refused.headers['x-phantom-blocked'] == 'scope'
        assert browse(settings, f'{base}/page').status_code == 200

        assert client.post('/api/v1/scope/entries', json={'value': f'{base}/page', 'effect': 'exclude'}).status_code == 201

        assert {flow.path: flow.in_scope for flow in stored_flows(client)} == {'/private/page': False, '/page': False}
