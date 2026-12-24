"""
Scheduled asset sync reads what is new in every workspace's recorded
research into its inventory, exactly as Sync does, and sends nothing.
"""

from fastapi.testclient import TestClient

from app.services.assets.schedule import sync_all
from tests.annotations_support import seed_flows, workspace_url


def test_every_workspace_is_synced(client: TestClient, workspace: dict) -> None:
    seed_flows(client, [{'host': '127.0.0.1', 'path': '/api/users'}])

    container = client.app.state.container

    assert client.portal.call(lambda: sync_all(container.session_factory, container.bus)) >= 1

    values = {row['value'] for row in client.get(f'{workspace_url()}/assets').json()['items']}

    assert any('127.0.0.1' in value for value in values)
