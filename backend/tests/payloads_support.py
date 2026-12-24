"""
Helpers shared by the payload collection tests.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from app.models import ProxyFlow


def base() -> str:
    """
    URL prefix of a payload route tree.

    Returns:
        The prefix.
    """

    return '/api/v1/payloads'

    return '/api/v1/payloads'


def create(client: TestClient, name: str, **fields: Any) -> Dict[str, Any]:
    """
    Create a collection that must succeed.
    """

    response = client.post(f'{base()}/collections', json={'name': name, **fields})

    assert response.status_code == 201, response.text

    return response.json()


def append(client: TestClient, collection: Dict[str, Any], values: List[str], **fields: Any) -> Dict[str, Any]:
    """
    Append values that must be accepted.
    """

    response = client.post(f'{base()}/collections/{collection["id"]}/items', json={'items': values, **fields})

    assert response.status_code == 201, response.text

    return response.json()


def values(client: TestClient, collection: Dict[str, Any], limit: int = 1000) -> List[str]:
    """
    Every value of a collection, read page by page.
    """

    found: List[str] = []
    cursor = None

    while True:
        params = {'limit': limit, **({'cursor': cursor} if cursor else {})}
        page = client.get(f'{base()}/collections/{collection["id"]}/items', params=params).json()
        found += [item['value'] for item in page['items']]
        cursor = page['next_cursor']

        if cursor is None:
            return found


def seed_flow(client: TestClient, ) -> int:
    """
    Store one captured flow in a workspace, as the proxy would.

    Returns:
        The flow id.
    """

    async def insert() -> int:
        """
        Insert the flow in its own unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            flow = ProxyFlow(
                method          = 'GET',
                scheme          = 'https',
                host            = 'app.test',
                port            = 443,
                path            = '/account',
                request_headers = [['Cookie', 'session=s3cr3t-session-value']],
                in_scope        = True,
            )

            session.add(flow)
            await session.commit()

            return flow.id

    return client.portal.call(insert)


def events(client: TestClient, subscription: Any) -> List[Dict[str, Any]]:
    """
    The events a bus subscription has received so far.
    """

    async def drain() -> List[Dict[str, Any]]:
        """
        Empty the inbox.
        """

        found = []

        while not subscription._queue.empty():
            found.append(subscription._queue.get_nowait().to_message())

        return found

    return client.portal.call(drain)
