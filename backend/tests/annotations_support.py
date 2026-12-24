"""
Helpers shared by the tag, annotation and saved view tests.
"""

from typing import Any, Dict, List, Optional, Tuple

from fastapi.testclient import TestClient
from sqlalchemy import text

from app.models import ProxyFlow


API = '/api/v1'


def vault_url(vault_id: int) -> str:
    """
    URL prefix of a vault.
    """

    return f'{API}/vaults/{vault_id}'


def two_vaults(client: TestClient) -> Tuple[int, int]:
    """
    Two independent vaults, scoped to a.test and b.test.
    """

    first = client.post(f'{API}/vaults', json={'name': 'A', 'target_domain': 'a.test', 'scope_enabled': True}).json()
    second = client.post(f'{API}/vaults', json={'name': 'B', 'target_domain': 'b.test', 'scope_enabled': True}).json()

    return first['id'], second['id']


def tag(client: TestClient, vault_id: int, name: str, color: str = 'gray') -> Dict[str, Any]:
    """
    Create a tag that must succeed.
    """

    response = client.post(f'{vault_url(vault_id)}/tags', json={'name': name, 'color': color})

    assert response.status_code == 201, response.text

    return response.json()


def annotate(client: TestClient, vault_id: int, kind: str, object_id: int, **fields: Any) -> Dict[str, Any]:
    """
    Set an annotation that must succeed.
    """

    response = client.put(f'{vault_url(vault_id)}/annotations/{kind}/{object_id}', json=fields)

    assert response.status_code == 200, response.text

    return response.json()


def target(client: TestClient, vault_id: int, identifier: str) -> Dict[str, Any]:
    """
    Create a target that must succeed.
    """

    response = client.post(f'{vault_url(vault_id)}/targets', json={'identifier': identifier})

    assert response.status_code == 201, response.text

    return response.json()


def finding(client: TestClient, vault_id: int, target_id: int, title: str = 'Reflected XSS') -> Dict[str, Any]:
    """
    Record a finding that must succeed.
    """

    response = client.post(f'{vault_url(vault_id)}/findings', json={'target_id': target_id, 'title': title})

    assert response.status_code == 201, response.text

    return response.json()


def seed_flows(client: TestClient, vault_id: int, rows: List[Dict[str, Any]]) -> List[int]:
    """
    Store captured flows in a vault, as the proxy would, in the given order.

    Args:
        client: Test client.
        vault_id: Owning vault.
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
                    'vault_id':    vault_id,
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


def flow_ids(client: TestClient, vault_id: int, params: Optional[Dict[str, Any]] = None) -> List[int]:
    """
    The ids of the history page the filters select.
    """

    response = client.get(f'{vault_url(vault_id)}/flows', params=params or {})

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
