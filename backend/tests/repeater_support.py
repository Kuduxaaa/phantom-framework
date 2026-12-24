"""
Helpers shared by the Repeater tests: tab and send calls over the REST
API, raw requests against the local target server
(`tests.intruder_support.target_server`), and reading stored rows.
"""

from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import RepeaterSend, RepeaterTab


API = '/api/v1'


def tabs_url() -> str:
    """
    The tab routes of a workspace.
    """

    return f'{API}/repeater/tabs'


def raw(path: str, method: str = 'GET', headers: Optional[List[str]] = None, body: str = '', host: str = '127.0.0.1') -> str:
    """
    A raw request with a Host header.
    """

    lines = [f'{method} {path} HTTP/1.1', f'Host: {host}', *(headers or [])]

    return '\r\n'.join(lines) + '\r\n\r\n' + body


def create(client: TestClient, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Open a tab.
    """

    response = client.post(tabs_url(), json=fields)

    assert response.status_code == status, response.text

    return response.json()


def target_tab(client: TestClient, target: Any, path: str = '/echo', **fields: Any) -> Dict[str, Any]:
    """
    Open a tab aimed at the local target server.
    """

    return create(client, raw=fields.pop('raw', raw(path)), scheme='http', host='127.0.0.1', port=target.port, **fields)


def patch(client: TestClient, tab_id: int, status: int = 200, **fields: Any) -> Dict[str, Any]:
    """
    Change a tab.
    """

    response = client.patch(f'{tabs_url()}/{tab_id}', json=fields)

    assert response.status_code == status, response.text

    return response.json()


def verb(client: TestClient, tab_id: int, name: str, status: int = 200, **body: Any) -> Dict[str, Any]:
    """
    POST /tabs/{id}/<name> (send, cancel, close, reopen, duplicate).
    """

    response = client.post(f'{tabs_url()}/{tab_id}/{name}', json=body or None)

    assert response.status_code == status, response.text

    return response.json()


def listing(client: TestClient, **query: Any) -> List[Dict[str, Any]]:
    """
    GET /tabs.
    """

    response = client.get(tabs_url(), params=query)

    assert response.status_code == 200, response.text

    return response.json()


def sends(client: TestClient, tab_id: int, **query: Any) -> Dict[str, Any]:
    """
    A page of a tab's sends.
    """

    response = client.get(f'{tabs_url()}/{tab_id}/sends', params=query)

    assert response.status_code == 200, response.text

    return response.json()


def stored_sends(client: TestClient, tab_id: Optional[int] = None) -> List[RepeaterSend]:
    """
    Send rows as stored.
    """

    async def read() -> List[RepeaterSend]:
        """
        Read them.
        """

        async with client.app.state.container.session_factory() as session:
            query = select(RepeaterSend).order_by(RepeaterSend.id)

            if tab_id is not None:
                query = query.where(RepeaterSend.tab_id == tab_id)

            return list((await session.execute(query)).scalars().all())

    return client.portal.call(read)


def stored_tab(client: TestClient, tab_id: int) -> Optional[RepeaterTab]:
    """
    A tab row as stored.
    """

    async def read() -> Optional[RepeaterTab]:
        """
        Read it.
        """

        async with client.app.state.container.session_factory() as session:
            return await session.get(RepeaterTab, tab_id)

    return client.portal.call(read)
