"""
Captured bodies live apart from flows, once per content: two replays of
the same answer share one stored body, flow detail and body search still
see it, bulk-imported rows are staged the same way, deleting the flows
leaves no orphan behind, and the integrity check recomputes every hash
and reports a body whose content no longer matches.
"""

from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from app.models import FlowBlob, ProxyFlow
from app.repositories.proxy_flow import ProxyFlowRepository
from tests.scan_lab import Lab, serving


API = '/api/v1'

ANSWER = 'same answer ' * 40


def handler(lab: Lab, request):
    from aiohttp import web

    lab.requests.append(request.path)

    return web.Response(text=ANSWER if request.path == '/same' else f'unique {request.path}')


def count_blobs(client: TestClient) -> int:
    async def go() -> int:
        async with client.app.state.container.session_factory() as session:
            return int((await session.execute(select(func.count(FlowBlob.sha256)))).scalar_one())

    return client.portal.call(go)


def test_bodies_are_stored_once_and_read_as_before(client: TestClient, workspace: dict) -> None:
    with serving(Lab(mode='blobs'), handler) as lab:
        first = client.post(f'{API}/replay', json={'method': 'POST', 'url': f'{lab.url}/same', 'body': 'needle-in-request'}).json()
        second = client.post(f'{API}/replay', json={'method': 'GET', 'url': f'{lab.url}/same'}).json()
        other = client.post(f'{API}/replay', json={'method': 'GET', 'url': f'{lab.url}/other'}).json()

    detail = client.get(f'{API}/flows/{second["id"]}').json()

    assert detail['response_body']['content'] == ANSWER and first['request_body']['content'] == 'needle-in-request'

    store = client.get(f'{API}/proxy/bodies').json()

    assert store['bodies'] == 3 and store['references'] == 4 and store['orphans'] == 0

    found = client.get(f'{API}/flows', params={'search': 'body:needle-in-request'}).json()
    ids = [item['id'] for item in (found['items'] if isinstance(found, dict) else found)]

    assert ids == [first['id']]

    deleted = client.request('DELETE', f'{API}/flows/{first["id"]}')

    assert deleted.status_code in (200, 204)
    assert client.get(f'{API}/proxy/bodies').json() == {'bodies': 2, 'bytes': len(ANSWER) + len('unique /other'), 'references': 2, 'orphans': 0}
    assert client.get(f'{API}/flows/{other["id"]}').json()['response_body']['content'] == 'unique /other'


def test_bulk_rows_are_staged_and_the_check_finds_damage(client: TestClient, workspace: dict) -> None:
    row = {
        'method': 'GET', 'scheme': 'http', 'host': '127.0.0.1', 'port': 80, 'path': '/bulk',
        'request_headers': [], 'response_headers': [], 'request_body': None, 'response_body': b'bulk body',
    }

    async def insert() -> None:
        async with client.app.state.container.session_factory() as session:
            await ProxyFlowRepository(session).insert_many([dict(row), dict(row, path='/bulk2')])
            await session.commit()

    client.portal.call(insert)

    assert count_blobs(client) == 1

    clean = client.post(f'{API}/proxy/bodies/verify').json()

    assert clean == {'checked': 1, 'broken': [], 'orphans_removed': 0}

    async def damage() -> str:
        async with client.app.state.container.session_factory() as session:
            sha = (await session.execute(select(ProxyFlow.response_sha).where(ProxyFlow.path == '/bulk'))).scalar_one()
            await session.execute(update(FlowBlob).where(FlowBlob.sha256 == sha).values(data=b'tampered'))
            await session.commit()

            return sha

    sha = client.portal.call(damage)

    assert client.post(f'{API}/proxy/bodies/verify').json()['broken'] == [sha]
