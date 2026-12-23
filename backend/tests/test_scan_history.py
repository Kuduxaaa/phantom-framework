"""
Scan requests in the HTTP history: off by default; with
`http.record_history` the requests a scan sends are kept as flows with
source `scan` (searchable with `source:scan`), blocked hosts are not,
and the recorder stops at its limit.
"""

import asyncio
import time

from fastapi.testclient import TestClient

from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient
from app.runtime.scan_history import ScanHistoryRecorder
from tests.intruder_support import target_server


def scan(client: TestClient, vault: dict, record: bool, engines: tuple = ('crawler',)) -> dict:
    with target_server() as server:
        host = client.post(f'/api/v1/vaults/{vault["id"]}/targets', json={'identifier': '127.0.0.1'})
        target_id = host.json()['id'] if host.status_code == 201 else client.get(f'/api/v1/vaults/{vault["id"]}/targets').json()[0]['id']
        base = f'/api/v1/vaults/{vault["id"]}/scans'
        started = client.post(base, json={
            'target_id': target_id,
            'url':       f'http://127.0.0.1:{server.port}/',
            'config': {
                'engines': list(engines),
                'crawl':   {'depth': 0, 'max_pages': 3},
                'signatures': {'tags': ['api-keys']},
                'http':    {'timeout': 5, 'record_history': record},
            },
        })

        assert started.status_code == 202, started.text

        deadline = time.time() + 20

        while time.time() < deadline:
            current = client.get(f'{base}/{started.json()["id"]}').json()

            if current['status'] in ('completed', 'failed', 'cancelled'):
                return current

            time.sleep(0.2)

    raise AssertionError('scan did not finish')


def history(client: TestClient, vault: dict, query: str) -> list:
    return client.get(f'/api/v1/vaults/{vault["id"]}/flows', params={'search': query}).json()


def test_scan_requests_reach_history_only_when_asked(client: TestClient, vault: dict) -> None:
    quiet = scan(client, vault, record=False)

    assert quiet['status'] == 'completed'
    assert history(client, vault, 'source:scan') == []

    loud = scan(client, vault, record=True)
    rows = history(client, vault, 'source:scan')

    assert loud['status'] == 'completed'
    assert rows and all(row['source'] == 'scan' for row in rows)
    assert loud['result_summary']['recorded_requests'] == len(rows)
    assert history(client, vault, 'source:browser') == []


def test_a_scan_with_signatures_keeps_its_requests(client: TestClient, vault: dict) -> None:
    """
    Counting the signature runs holds the database's write lock until the
    scan ends; the history is written before that, not refused by it.
    """

    done = scan(client, vault, record=True, engines=('crawler', 'signature'))
    summary = done['result_summary']

    assert done['status'] == 'completed' and summary['signature']['signatures'] > 0
    assert summary['recorded_requests'] > summary['crawler']['pages_crawled'] and 'lost_requests' not in summary
    assert history(client, vault, 'source:scan')


def test_blocked_requests_are_not_recorded_and_the_limit_holds() -> None:
    kept = []

    async def record(exchange: dict) -> None:
        kept.append(exchange['url'])

    async def run() -> None:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, recorder=record, headers={'X-Scan': '1'})

        try:
            with target_server() as server:
                await client.request('GET', f'http://127.0.0.1:{server.port}/ok')
                await client.request('GET', 'http://outside.test/')

        finally:
            await client.close()

    asyncio.run(run())

    assert len(kept) == 1 and kept[0].endswith('/ok')


def test_the_recorder_keeps_at_most_its_limit() -> None:
    recorder = ScanHistoryRecorder(session_factory=None, bus=None, vault_id=1, scope=ScopePolicy.from_rules({'in': ['127.0.0.1']}), limit=0)

    asyncio.run(recorder.record({'method': 'GET', 'url': 'http://127.0.0.1/', 'response': {'status_code': 200}}))

    assert (recorder.recorded, recorder.dropped) == (0, 1)
