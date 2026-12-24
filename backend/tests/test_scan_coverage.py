"""
What a scan says about its own coverage: one the engagement rules stop is
not a clean scan, rule changes reach running work, every place a signature
matches is its own finding, and payloads go out with their variables.
"""

import asyncio
import time

from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from app.core.engagement import rules_from
from app.core.scanners.signature_scanner import SignatureScanner
from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient, TestingRefused
from app.engines.signature import SignatureEngine, by_place
from app.runtime.engagement import EngagementRuntime
from tests.intruder_support import target_server


REDIRECT = {
    'id':                   'redirect',
    'name':                 'Redirect',
    'severity':             'low',
    'variables':            {'evil': 'evil.example'},
    'stop_at_first_match':  True,
    'requests': [{
        'method':             'GET',
        'path':               ['/a?next={{payload}}', '/b?next={{payload}}', '/safe?next={{payload}}'],
        'attack':             'batteringram',
        'payloads':           {'payload': ['https://{{evil}}/', '{{7*7}}']},
        'matchers':           [{'type': 'regex', 'part': 'header', 'regex': ['location: https://{{evil}}/']}],
        'matchers_condition': 'and',
    }],
}


class Site:
    """
    Answers like a site that redirects anywhere, except from `/safe`.
    """

    def __init__(self) -> None:
        self.asked = []

    async def request(self, method: str, url: str, **_options) -> dict:
        self.asked.append(url)
        place, _, value = url.partition('?next=')
        headers = {} if place.endswith('/safe') else {'location': value}

        return {'url': url, 'status_code': 302, 'headers': headers, 'body': '', 'raw': '', 'elapsed': 0}


def test_variables_reach_payloads_and_matchers_and_places_stay_apart() -> None:
    site = Site()
    result = asyncio.run(SignatureScanner(http_client=site).scan_with_signature(REDIRECT, 'http://127.0.0.1'))
    places = by_place(result['results'])

    assert not any('{{evil}}' in url for url in site.asked)
    assert any('{{7*7}}' in url for url in site.asked)
    assert [[match['url'] for match in matches] for matches in places] == [['http://127.0.0.1/a?next=https://evil.example/'], ['http://127.0.0.1/b?next=https://evil.example/']]

    reports = [SignatureEngine._finding({'pk': 1, 'definition': REDIRECT}, matches) for matches in places]

    assert [report.affected_url for report in reports] == ['http://127.0.0.1/a', 'http://127.0.0.1/b']
    assert all(report.evidence['total_matches'] == 1 for report in reports)


def test_a_refused_request_stops_the_scan_client() -> None:
    answers = [None, 'The daily request budget of 1 is spent', None]

    async def run() -> None:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, admission=lambda: answers.pop(0))

        try:
            with target_server() as server:
                url = f'http://127.0.0.1:{server.port}/ok'
                assert (await client.request('GET', url))['status_code'] == 200

                for _ in range(2):
                    with pytest.raises(TestingRefused, match='budget of 1 is spent'):
                        await client.request('GET', url)

        finally:
            await client.close()

    asyncio.run(run())


def test_changed_rules_reach_running_jobs() -> None:
    async def run() -> None:
        runtime = EngagementRuntime(None, SimpleNamespace(halted=False))
        first = rules_from({'active_testing': True})
        runtime._counts[first.day(runtime.now())] = 0

        await runtime.prime(first)
        admit = runtime.admitter(first)
        assert admit() is None

        await runtime.prime(rules_from({'active_testing': False}))
        assert 'Active testing is turned off' in (admit() or '')

    asyncio.run(run())


def test_a_scan_out_of_budget_does_not_look_clean(client: TestClient, workspace: dict) -> None:
    client.put('/api/v1/engagement', json={'daily_budget': 5})
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()

    with target_server() as server:
        started = client.post('/api/v1/scans', json={
            'target_id': target['id'],
            'url':       f'http://127.0.0.1:{server.port}/',
            'config':    {'engines': ['crawler', 'signature'], 'crawl': {'depth': 0, 'max_pages': 3, 'browser': False}, 'signatures': {'tags': ['sqli', 'xss']}},
        })

        assert started.status_code == 202, started.text
        address = f'/api/v1/scans/{started.json()["id"]}'
        deadline = time.time() + 30

        while (scan := client.get(address).json())['status'] in ('queued', 'running') and time.time() < deadline:
            time.sleep(0.1)

    assert scan['status'] == 'failed'
    assert 'daily request budget of 5' in scan['error_message']

    compared = client.get(f'{address}/compare').json()

    assert compared['partial'] is True and compared['gone'] == []
