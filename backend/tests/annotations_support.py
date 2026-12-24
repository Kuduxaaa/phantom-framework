"""
Helpers shared by the tag, annotation and saved view tests.
"""

from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.models import ProxyFlow


API = '/api/v1'


def workspace_url() -> str:
    """
    URL prefix of a workspace.
    """

    return f'{API}'


def scoped_workspace(client: TestClient) -> None:
    """
    The workspace, scoped to a.test.
    """

    client.patch(f'{API}/workspace', json={'name': 'A', 'target_domain': 'a.test', 'scope_enabled': True, 'scope_rules': {'in': ['a.test', '*.a.test'], 'out': []}})


def tag(client: TestClient, name: str, color: str = 'gray') -> Dict[str, Any]:
    """
    Create a tag that must succeed.
    """

    response = client.post(f'{workspace_url()}/tags', json={'name': name, 'color': color})

    assert response.status_code == 201, response.text

    return response.json()


def annotate(client: TestClient, kind: str, object_id: int, **fields: Any) -> Dict[str, Any]:
    """
    Set an annotation that must succeed.
    """

    response = client.put(f'{workspace_url()}/annotations/{kind}/{object_id}', json=fields)

    assert response.status_code == 200, response.text

    return response.json()


def target(client: TestClient, identifier: str) -> Dict[str, Any]:
    """
    Create a target that must succeed.
    """

    response = client.post(f'{workspace_url()}/targets', json={'identifier': identifier})

    assert response.status_code == 201, response.text

    return response.json()


def finding(client: TestClient, target_id: int, title: str = 'Reflected XSS') -> Dict[str, Any]:
    """
    Record a finding that must succeed.
    """

    response = client.post(f'{workspace_url()}/findings', json={'target_id': target_id, 'title': title})

    assert response.status_code == 201, response.text

    return response.json()


def seed_flows(client: TestClient, rows: List[Dict[str, Any]]) -> List[int]:
    """
    Store captured flows in a workspace, as the proxy would, in the given order.

    Args:
        client: Test client.
        rows: Column overrides per flow (method, host, path, status_code,
            in_scope).

    Returns:
        The flow ids, ascending.
    """

    async def insert() -> List[int]:
        """
        Insert the flows in one unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            flows = [
                ProxyFlow(**{
                    'method':      'GET',
                    'scheme':      'https',
                    'host':        'app.test',
                    'port':        443,
                    'path':        '/',
                    'status_code': 200,
                    'in_scope':    True,
                    **row,
                })
                for row in rows
            ]

            session.add_all(flows)
            await session.commit()

            return [flow.id for flow in flows]

    return client.portal.call(insert)


def flow_ids(client: TestClient, params: Optional[Dict[str, Any]] = None) -> List[int]:
    """
    The ids of the history page the filters select.
    """

    response = client.get(f'{workspace_url()}/flows', params=params or {})

    assert response.status_code == 200, response.text

    return [flow['id'] for flow in response.json()]


def count_rows(client: TestClient, table: str) -> int:
    """
    Rows of a table, read directly from the database.
    """

    async def count() -> int:
        """
        Count in its own unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            return int((await session.execute(text(f'SELECT COUNT(*) FROM {table}'))).scalar_one())

    return client.portal.call(count)
