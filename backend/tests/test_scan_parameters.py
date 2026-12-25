"""
Parameters in the inventory: what a scan found on the site counts, what it
guessed or sent as a payload does not.
"""

import asyncio
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.assets.flow_evidence import FlowFacts, flow_evidence
from app.core.assets.record_evidence import scan_evidence
from app.models import ResearchAsset, Target
from app.repositories.asset_sources import AssetSourceRepository
from app.runtime.scan_traffic import ScanTraffic


class Bus:
    async def emit(self, kind: str, data: dict) -> None:
        return None


def parameters(evidence: object) -> dict:
    return {draft.key: draft.attributes['parameters'] for draft in evidence.assets if draft.attributes.get('parameters')}


def test_a_scan_adds_the_parameters_of_its_pages() -> None:
    found = parameters(scan_evidence('http://a.test/', 1, [
        {'url': 'http://a.test/search', 'params': ['q']},
        {'url': 'http://a.test/help', 'params': []},
    ]))

    assert len(found) == 1 and list(found.values()) == [['q']] and '/search' in next(iter(found))
    assert parameters(scan_evidence('http://a.test/', 1, None)) == {}


def test_the_query_of_a_scan_request_names_no_parameters() -> None:
    def flow(source: str) -> FlowFacts:
        return FlowFacts(id=1, method='GET', scheme='http', host='a.test', port=80, path='/search', query='q=1&debug=1', status_code=200, source=source)

    assert parameters(flow_evidence(flow('scan'))) == {}
    assert parameters(flow_evidence(flow('intruder'))) == {}
    assert list(parameters(flow_evidence(flow('proxy'))).values()) == [['q', 'debug']]


def test_the_parameters_of_forms_join_their_page() -> None:
    async def run() -> list:
        traffic = ScanTraffic(Bus(), 1)
        traffic.stage = 'crawler'
        traffic.add(method='GET', url='http://a.test/search', status=200, duration=1, size=1, mime='text/html')
        traffic.takes('http://a.test/', ['/search?q={{payload}}&sort=', '/gone?x={{payload}}'])
        pages = traffic.snapshot()['pages']
        await traffic.close()

        return pages

    assert [(page['url'], page['params']) for page in asyncio.run(run())] == [('http://a.test/search', ['q', 'sort'])]


def test_an_inventory_read_the_earlier_way_is_read_again(client: TestClient, workspace: dict) -> None:
    seen = datetime.now(timezone.utc)

    async def write() -> None:
        async with client.app.state.container.session_factory() as session:
            (await AssetSourceRepository(session).state()).stats = {}
            session.add(Target(identifier='a.test'))
            session.add(ResearchAsset(asset_type='endpoint', key='GET http://a.test:80/x', value='/x', first_seen_at=seen, last_seen_at=seen, origin='proxy_flow', attributes={'parameters': ['guess'], 'method': 'GET'}, sources={'proxy_flow': {'count': 1}}))
            await session.commit()

    async def read() -> dict:
        async with client.app.state.container.session_factory() as session:
            return (await session.execute(select(ResearchAsset).where(ResearchAsset.key == 'GET http://a.test:80/x'))).scalar_one().attributes

    assert client.post('/api/v1/assets/sync').json()['rebuild'] is False
    client.portal.call(write)

    assert client.post('/api/v1/assets/sync').json()['rebuild'] is True
    assert client.portal.call(read) == {'method': 'GET'}
    assert client.post('/api/v1/assets/sync').json()['rebuild'] is False
