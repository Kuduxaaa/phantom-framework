"""
End-to-end tests: scan lifecycle with realtime events, proxy capture and
replay, against a local vulnerable lab server.
"""

import time

import httpx

from fastapi.testclient import TestClient


TERMINAL = {'completed', 'failed', 'cancelled'}


def test_scan_lifecycle_streams_events_and_records_findings(
    client:     TestClient,
    workspace:      dict,
    lab_server: str,
) -> None:
    """
    A scan moves queued -> running -> completed, streams events and stores
    the findings it produces.
    """

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    seen = []

    with client.websocket_connect('/api/v1/ws') as ws:
        ws.receive_json()
        ws.send_json({'op': 'subscribe'})
        ws.receive_json()

        created = client.post('/api/v1/scans', json={
            'target_id': target['id'],
            'url':       f'{lab_server}/',
            'config':    {'signatures': {'tags': ['xss']}},
        })

        assert created.status_code == 202
        assert created.json()['status'] == 'queued'

        deadline = time.time() + 120

        while time.time() < deadline:
            message = ws.receive_json()
            seen.append(message['type'])

            if message['type'] == 'scan.updated' and message['data']['status'] in TERMINAL:
                final = message['data']
                break

    assert final['status'] == 'completed'
    assert 'scan.log' in seen
    assert 'finding.created' in seen

    findings = client.get('/api/v1/findings').json()
    detail = client.get(f'/api/v1/scans/{created.json()["id"]}').json()

    assert any('/search' in (finding['affected_url'] or '') for finding in findings)
    assert detail['log'][-1]['text'].startswith('Scan completed')
    assert client.post(f'/api/v1/scans/{final["id"]}/cancel').status_code == 409


def test_scan_rejects_out_of_scope_url(client: TestClient, workspace: dict) -> None:
    """
    The start URL of a scan must be in scope.
    """

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()

    response = client.post('/api/v1/scans', json={
        'target_id': target['id'],
        'url':       'http://example.com/',
    })

    assert response.status_code == 422
    assert response.json()['error']['code'] == 'out_of_scope'


def test_proxy_captures_traffic_and_replays(client: TestClient, workspace: dict, lab_server: str, settings) -> None:
    """
    Traffic through the proxy is stored in the workspace's history with scope
    flags, and the replay tool records its own flows.
    """

    status = client.post('/api/v1/proxy/start', json={}).json()

    assert status['running'] is True
    assert status['host'] == '127.0.0.1'

    with httpx.Client(proxy=f'http://127.0.0.1:{settings.PROXY_PORT}') as browser:
        assert browser.get(f'{lab_server}/search?q=captured').status_code == 200

    flows = []

    for _ in range(50):
        flows = client.get('/api/v1/flows').json()

        if flows:
            break

        time.sleep(0.1)

    assert flows[0]['path'] == '/search'
    assert flows[0]['in_scope'] is True

    detail = client.get(f'/api/v1/flows/{flows[0]["id"]}').json()

    assert 'captured' in detail['response_body']['content']

    replayed = client.post('/api/v1/replay', json={
        'method': 'GET',
        'url':    f'{lab_server}/?q=replayed',
    }).json()

    assert replayed['source'] == 'replay'
    assert 'replayed' in replayed['response_body']['content']

    out_of_scope = client.post('/api/v1/replay', json={'method': 'GET', 'url': 'http://example.com/'})

    assert out_of_scope.status_code == 422
    assert client.post('/api/v1/proxy/stop').json()['running'] is False
