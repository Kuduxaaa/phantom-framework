"""
Access checks keep to their workspace, report unsafe methods as a choice, and
refuse an agent that asks for them.
"""

import pytest

from app.core.agents.context import agent_call
from app.core.exceptions import PermissionDeniedError
from app.schemas.access_checks import AccessCheckCreate
from tests.access_support import access_url, capture, practice_app
from tests.annotations_support import seed_flows


@pytest.fixture
def app():
    with practice_app() as running:
        yield running


def test_unsafe_methods_are_skipped_unless_chosen(client, workspace):
    ids = seed_flows(client, [
        {'host': '127.0.0.1', 'port': 9, 'scheme': 'http', 'path': '/api/orders', 'method': 'POST', 'status_code': 200, 'response_size': 10},
    ])

    safe = client.post(f"{access_url()}/preview", json={'flow_ids': ids, 'unsafe': False}).json()
    unsafe = client.post(f"{access_url()}/preview", json={'flow_ids': ids, 'unsafe': True}).json()

    assert safe['skipped'].get('changes_data') == 1
    assert unsafe['changing'] == 1


def test_agent_cannot_start_an_unsafe_check(client, workspace, app):
    captured = capture(client, app, '/api/me', 'alice-token', {'id': 11}, method='POST')
    container = client.app.state.container

    async def attempt():
        async with container.session_factory() as session:
            from app.services.access import AccessService

            service = AccessService(session, container.bus, container.access)

            with agent_call():
                await service.create(AccessCheckCreate(flow_ids=[captured], unsafe=True))

    with pytest.raises(PermissionDeniedError):
        client.portal.call(attempt)
