"""
Watching programs: the scheduled refresh reads only watched, listed
programs whose scope is due, skips accounts that are refused, and its
changes land in the scope inbox until marked seen; a widening change
still waits for adoption after it is seen.
"""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.services.bounty_schedule import refresh_due
from tests.bounty_fixtures import scope
from tests.test_bounty_programs import BASE, connect, setup


def due(client: TestClient, hours_later: int = 0) -> int:
    container = client.app.state.container

    return client.portal.call(lambda: refresh_due(container.session_factory, container.bus, container.settings, container.bounty_transport, datetime.now(timezone.utc) + timedelta(hours=hours_later)))


def test_watched_programs_refresh_on_schedule_and_fill_the_inbox(client: TestClient) -> None:
    server = setup(client)
    account = connect(client)

    client.post(f'{BASE}/accounts/{account["id"]}/sync')

    programs = {row['handle']: row for row in client.get(f'{BASE}/programs').json()}
    acme = programs['acme']['id']

    assert due(client) == 0

    client.patch(f'{BASE}/programs/{acme}', json={'watched': True})

    assert due(client) == 1
    assert due(client) == 0
    assert client.get(f'{BASE}/inbox').json() == []

    client.put(f'{BASE}/programs/{acme}/workspace', json={'confirm': True})
    server.scopes['acme'] = [*server.scopes['acme'], scope('30', 'URL', 'beta.acme.test')]

    assert due(client, hours_later=13) == 1

    [item] = client.get(f'{BASE}/inbox').json()

    assert (item['handle'], item['pending_review'], item['snapshot']['widened']) == ('acme', True, True)
    assert client.post(f'{BASE}/inbox/seen', json={'snapshot_ids': [item['snapshot']['id']]}).json() == {'seen': 1}
    assert client.get(f'{BASE}/inbox').json() == []
    assert client.get(f'{BASE}/programs/{acme}').json()['pending_review'] is True

    server.refuse = 401
    client.post(f'{BASE}/accounts/{account["id"]}/check')

    assert due(client, hours_later=40) == 0
