"""
A scan follows the scope while it runs: taking its address out stops it,
says so and is logged; and what a stopped scan had found, dismissed
findings included, stays in its record.
"""

import asyncio
import time

from aiohttp import web
from fastapi.testclient import TestClient

from tests.scan_lab import Lab, answer, serving


def finished(client: TestClient, scan_id: int) -> dict:
    deadline = time.time() + 60

    while (scan := client.get(f'/api/v1/scans/{scan_id}').json())['status'] in ('queued', 'running') and time.time() < deadline:
        time.sleep(0.05)

    return scan


def test_an_excluded_address_stops_the_scan_and_keeps_what_it_found(client: TestClient, workspace: dict) -> None:
    async def handler(lab: Lab, request: web.Request) -> web.Response:
        await asyncio.sleep(0.02)

        return answer(lab, request)

    with serving(Lab(mode='vulnerable'), handler) as lab:
        address = f'127.0.0.1:{lab.port}'
        client.patch('/api/v1/workspace', json={'scope_enabled': True, 'scope_rules': {'in': [address], 'out': []}})
        target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
        payload = {'target_id': target['id'], 'url': f'{lab.url}/product?id=1', 'config': {'crawl': {'depth': 0, 'max_pages': 2, 'api_metadata': False}, 'signatures': {'tags': ['sqli', 'xss']}, 'access': {'enabled': False}}}

        full = finished(client, client.post('/api/v1/scans', json=payload).json()['id'])
        seen = {item['finding_id'] for item in full['result_summary']['observed']}

        assert full['status'] == 'completed' and seen and None not in seen, full['result_summary']

        dismissed = min(seen)
        client.patch(f'/api/v1/findings/{dismissed}', json={'status': 'false_positive'})

        again = finished(client, client.post('/api/v1/scans', json=payload).json()['id'])

        assert dismissed in {item['finding_id'] for item in again['result_summary']['observed']}
        assert client.get(f'/api/v1/scans/{again["id"]}/compare').json()['new'] == []

        slow = client.post('/api/v1/scans', json={**payload, 'config': {**payload['config'], 'http': {'requests_per_second': 20}}}).json()['id']
        before = len(lab.requests)

        while len(lab.requests) < before + 5:
            time.sleep(0.02)

        excluded = client.post('/api/v1/scope/entries', json={'value': address, 'effect': 'exclude'})

        assert excluded.status_code == 201, excluded.text

        time.sleep(0.5)
        settled = len(lab.requests)
        stopped = finished(client, slow)

        assert stopped['status'] == 'failed' and 'no longer in the scope' in stopped['error_message'], stopped
        assert len(lab.requests) == settled < before + 60

        logged = client.get('/api/v1/engagement/decisions').json()
        rows = logged if isinstance(logged, list) else logged['items']

        assert rows[0]['reason'] == 'scan_stopped' and rows[0]['outcome'] == 'refused'
