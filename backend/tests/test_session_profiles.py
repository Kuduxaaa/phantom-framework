"""
Session profiles: values encrypted at rest and never returned (hints for
the user only), kept when an edit leaves them null, user-only changes,
workspace isolation, a Repeater tab sending as a profile (headers replaced,
scoped cookies merged, flows labelled, 401 marking the profile expired),
and the health check.
"""

from sqlalchemy import select

from fastapi.testclient import TestClient

from app.models import SessionProfile
from tests.intruder_support import target_server
from tests.repeater_support import patch, raw, target_tab, verb
from tests.test_mcp import tool, tool_error


SECRET = 'Bearer eyJhbGciOiJIUzI1NiJ9.admin-session-secret'


def base() -> str:
    return '/api/v1/session-profiles'


def admin(client: TestClient, **extra) -> dict:
    response = client.post(base(), json={
        'name':    'Admin',
        'role':    'admin',
        'headers': [{'name': 'Authorization', 'value': SECRET}],
        'cookies': [
            {'name': 'session', 'value': 'admin-cookie-1234', 'domain': '127.0.0.1', 'host_only': True},
            {'name': 'elsewhere', 'value': 'nope-nope-nope', 'domain': 'other.test'},
        ],
        **extra,
    })

    assert response.status_code == 201, response.text

    return response.json()


def stored_secrets(client: TestClient, profile_id: int) -> str:
    async def load() -> str:
        async with client.app.state.container.session_factory() as session:
            return (await session.execute(select(SessionProfile.secrets).where(SessionProfile.id == profile_id))).scalar_one()

    return client.portal.call(load)


def test_values_are_encrypted_and_never_returned(client: TestClient, workspace: dict) -> None:
    created = admin(client)

    assert SECRET not in str(created) and created['headers'] == [{'name': 'Authorization', 'hint': SECRET[-4:]}]
    assert created['cookies'][0] == {'name': 'session', 'domain': '127.0.0.1', 'path': '/', 'host_only': True, 'hint': '1234'}
    assert SECRET not in stored_secrets(client, created['id']) and 'admin-cookie' not in stored_secrets(client, created['id'])

    kept = client.patch(f'{base()}/{created["id"]}', json={'headers': [{'name': 'Authorization'}, {'name': 'X-Tenant', 'value': 'acme'}]}).json()

    assert [item['name'] for item in kept['headers']] == ['Authorization', 'X-Tenant'] and kept['headers'][0]['hint'] == SECRET[-4:]
    assert kept['health'] == 'unknown'
    assert client.post(base(), json={'name': 'admin'}).status_code == 409
    assert client.post(base(), json={'name': 'Bad', 'headers': [{'name': 'X', 'value': 'a\r\nInjected: 1'}]}).status_code == 422
    assert client.patch(f'{base()}/{created["id"]}', json={'headers': [{'name': 'X-New'}]}).status_code == 422


def test_a_tab_sends_as_the_profile(client: TestClient, workspace: dict) -> None:
    created = admin(client)

    with target_server() as target:
        tab = target_tab(client, target, raw=raw('/echo', headers=['Authorization: Bearer mine', 'Cookie: theme=dark; session=old']))
        patch(client, tab['id'], session_profile_id=created['id'])

        result = verb(client, tab['id'], 'send')
        headers = dict(target.received[-1]['headers'])

        assert headers['Authorization'] == SECRET and headers['Cookie'] == 'theme=dark; session=admin-cookie-1234'
        assert result['tab']['session_profile_id'] == created['id']

        flow = client.get(f'/api/v1/flows/{result["flow"]["id"]}').json()

        assert flow['session_label'] == 'admin'

        expired_tab = target_tab(client, target, raw=raw('/status/401'))
        patch(client, expired_tab['id'], session_profile_id=created['id'])
        verb(client, expired_tab['id'], 'send')

    profile = client.get(f'{base()}/{created["id"]}').json()

    assert profile['health'] == 'expired' and '401' in profile['health_note']

    assert client.delete(f'{base()}/{created["id"]}').status_code == 204
    assert client.get(f'/api/v1/repeater/tabs/{tab["id"]}').json()['session_profile_id'] is None


def test_the_health_check_records_whether_the_identity_works(client: TestClient, workspace: dict) -> None:
    with target_server() as target:
        created = admin(client, check={'url': f'http://127.0.0.1:{target.port}/echo', 'expect_status': 200, 'expect_text': 'admin-cookie-1234'})
        healthy = client.post(f'{base()}/{created["id"]}/check').json()

        assert healthy['health'] == 'healthy' and healthy['health_checked_at'] is not None

        client.patch(f'{base()}/{created["id"]}', json={'check': {'url': f'http://127.0.0.1:{target.port}/status/403'}})
        expired = tool(client, 'session_profile_check', profile_id=created['id'])

    assert expired['health'] == 'expired'
    assert tool_error(client, 'session_profile_check', profile_id=99999)['code'] == 'not_found'
