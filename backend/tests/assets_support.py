"""
Helpers shared by the asset tests: captured flows with headers, sync
and inventory calls over the REST API.
"""

from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient
from sqlalchemy import text

from tests.annotations_support import seed_flows, vault_url
from tests.comparer_support import call


def assets_url(vault_id: int) -> str:
    """
    The asset routes of a vault.
    """

    return f'{vault_url(vault_id)}/assets'


def scoped_vault(client: TestClient, name: str = 'Shop', domain: str = 'shop.test') -> int:
    """
    A vault scoped to a domain and its subdomains.
    """

    return call(client, 'POST', '/api/v1/vaults', 201, name=name, target_domain=domain, scope_enabled=True)['id']


def shop_flows(client: TestClient, vault_id: int, host: str = 'api.shop.test') -> List[int]:
    """
    A small capture of one API: numeric and UUID ids, a static file, a
    response with technology headers, a GraphQL entry point and a
    WebSocket handshake.
    """

    headers = [['server', 'nginx/1.25.3'], ['x-powered-by', 'PHP/8.2.1'], ['set-cookie', 'PHPSESSID=abc123; path=/']]

    return seed_flows(client, vault_id, [
        {'host': host, 'path': '/users/12', 'query': 'expand=orders&token=secret', 'response_headers': headers},
        {'host': host, 'path': '/users/9001', 'response_headers': [['server', 'nginx/1.25.3']]},
        {'host': host, 'path': '/orders/3fa85f64-5717-4562-b3fc-2c963f66afa6', 'method': 'DELETE'},
        {'host': host, 'path': '/static/logo.png', 'mime_type': 'image/png'},
        {'host': host, 'path': '/graphql', 'method': 'POST'},
        {'host': host, 'path': '/live', 'kind': 'websocket', 'status_code': 101},
        {'host': 'shop.test', 'path': '/', 'scheme': 'http', 'port': 80, 'response_headers': [['server', 'Apache/2.4.41 (Ubuntu)']]},
    ])


def sync(client: TestClient, vault_id: int, rebuild: bool = False) -> Dict[str, Any]:
    """
    Run a sync (or rebuild) that must succeed.
    """

    return call(client, 'POST', f'{assets_url(vault_id)}/{"rebuild" if rebuild else "sync"}')


def listing(client: TestClient, vault_id: int, expect: int = 200, **params: Any) -> Any:
    """
    One page of the inventory.
    """

    response = client.get(assets_url(vault_id), params=params)

    assert response.status_code == expect, response.text

    return response.json()


def by_key(client: TestClient, vault_id: int, **params: Any) -> Dict[str, Dict[str, Any]]:
    """
    Every asset of a vault keyed by `type key`.
    """

    page = listing(client, vault_id, limit=500, **params)

    return {f'{item["type"]} {item["key"]}': item for item in page['items']}


def detail(client: TestClient, vault_id: int, asset_id: int, expect: int = 200) -> Any:
    """
    One asset in full.
    """

    return call(client, 'GET', f'{assets_url(vault_id)}/{asset_id}', expect)


def create(client: TestClient, vault_id: int, expect: int = 201, **fields: Any) -> Any:
    """
    Add an asset by hand.
    """

    return call(client, 'POST', assets_url(vault_id), expect, **fields)


def importing(client: TestClient, vault_id: int, format: str, content: str, dry_run: bool = True, expect: int = 200, base_url: Optional[str] = None) -> Any:
    """
    Run an import or its dry run.
    """

    body: Dict[str, Any] = {'format': format, 'content': content, 'dry_run': dry_run}

    if base_url:
        body['base_url'] = base_url

    return call(client, 'POST', f'{assets_url(vault_id)}/import', expect, **body)


def history_rows(client: TestClient, asset_id: int) -> int:
    """
    Stored history entries of one asset, read directly.
    """

    async def count() -> int:
        """
        Count in its own unit of work.
        """

        async with client.app.state.container.session_factory() as session:
            query = text('SELECT COUNT(*) FROM asset_events WHERE asset_id = :id')

            return int((await session.execute(query, {'id': asset_id})).scalar_one())

    return client.portal.call(count)
