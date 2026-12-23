"""
Access checks keep to their vault, report unsafe methods as a choice, and
refuse an agent that asks for them.
"""

import pytest

from app.core.agents.context import agent_call
from app.core.exceptions import PermissionDeniedError
from app.schemas.access_checks import AccessCheckCreate
from tests.access_support import access_url, capture, make_account, practice_app
from tests.annotations_support import seed_flows


@pytest.fixture
def app():
    with practice_app() as running:
        yield running


def test_check_is_not_visible_from_another_vault(client, vault, app):
    other = client.post('/api/v1/vaults', json={'name': 'Other', 'target_domain': '127.0.0.1'}).json()
    make_account(client, vault['id'], 'Alice', 'alice-token', 'customer')
    captured = capture(client, vault['id'], app, '/api/me', 'alice-token', {'id': 11, 'email': 'alice@example.com'})

    created = client.post(access_url(vault['id']), json={'flow_ids': [captured]})

    assert created.status_code == 201, created.text
    check_id = created.json()['id']

    assert client.get(f"{access_url(other['id'])}/{check_id}").status_code == 404


def test_unsafe_methods_are_skipped_unless_chosen(client, vault):
    ids = seed_flows(client, vault['id'], [
        {'host': '127.0.0.1', 'port': 9, 'scheme': 'http', 'path': '/api/orders', 'method': 'POST', 'status_code': 200, 'response_size': 10},
    ])

    safe = client.post(f"{access_url(vault['id'])}/preview", json={'flow_ids': ids, 'unsafe': False}).json()
    unsafe = client.post(f"{access_url(vault['id'])}/preview", json={'flow_ids': ids, 'unsafe': True}).json()

    assert safe['skipped'].get('changes_data') == 1
    assert unsafe['changing'] == 1


def test_agent_cannot_start_an_unsafe_check(client, vault, app):
    captured = capture(client, vault['id'], app, '/api/me', 'alice-token', {'id': 11}, method='POST')
    container = client.app.state.container

    async def attempt():
        async with container.session_factory() as session:
            from app.services.access import AccessService

            service = AccessService(session, container.bus, container.access)

            with agent_call():
                await service.create(vault['id'], AccessCheckCreate(flow_ids=[captured], unsafe=True))

    with pytest.raises(PermissionDeniedError):
        client.portal.call(attempt)
