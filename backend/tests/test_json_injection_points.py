"""
The signature stage fuzzes JSON request bodies the user has already sent:
`json_requests_of` finds the POST/PUT/PATCH flows of a site whose body is
a flat JSON object, one for every path and set of fields, and leaves the
rest (other methods, other hosts, form and other bodies) out.
"""

import asyncio

from typing import Any, Dict, List

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models import FlowSource
from app.models.base import Base
from app.repositories.proxy_flow import ProxyFlowRepository


JSON = [('Content-Type', 'application/json')]


def row(**changes: Any) -> Dict[str, Any]:
    return {
        'source': FlowSource.PROXY, 'method': 'POST', 'scheme': 'http', 'host': 'lab.test', 'port': 80,
        'path': '/api/search', 'query': None, 'status_code': 200, 'request_headers': JSON, 'response_headers': [], 'in_scope': True, **changes,
    }


def points_of(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    async def go() -> List[Dict[str, Any]]:
        engine = create_async_engine('sqlite+aiosqlite://')

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        async with async_sessionmaker(engine)() as session:
            flows = ProxyFlowRepository(session)

            for values in rows:
                await flows.insert_one(values)

            found = await flows.json_requests_of('http://lab.test/', 50)

        await engine.dispose()

        return found

    return asyncio.run(go())


def test_finds_a_json_body_and_ignores_the_rest() -> None:
    found = points_of([
        row(request_body=b'{"q": "shoes", "page": 1}'),
        row(path='/api/login', request_body=b'{"user": "a", "pass": "b"}'),
        row(method='GET', request_body=b'{"q": "x"}'),
        row(host='else.test', request_body=b'{"q": "x"}'),
        row(path='/form', request_headers=[('Content-Type', 'application/x-www-form-urlencoded')], request_body=b'q=shoes'),
        row(path='/array', request_body=b'[1, 2, 3]'),
        row(path='/broken', request_body=b'{not json'),
        row(path='/empty', request_body=b''),
    ])

    assert found == [
        {'method': 'POST', 'path': '/api/login', 'body': {'user': 'a', 'pass': 'b'}},
        {'method': 'POST', 'path': '/api/search', 'body': {'q': 'shoes', 'page': 1}},
    ]


def test_one_point_per_path_and_set_of_fields() -> None:
    found = points_of([
        row(request_body=b'{"q": "a"}'),
        row(request_body=b'{"q": "b"}'),
        row(request_body=b'{"q": "c", "page": 2}'),
    ])

    assert [(point['path'], sorted(point['body'])) for point in found] == [
        ('/api/search', ['page', 'q']),
        ('/api/search', ['q']),
    ]
