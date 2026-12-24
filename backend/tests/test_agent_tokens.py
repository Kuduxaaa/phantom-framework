"""
Personal access tokens through the user-only Connections API: shown once,
validation, user-only guard, expiry, rotation, revocation and edits.
"""

import re

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.exceptions import PermissionDeniedError
from app.core.redaction import agent_call
from app.models.agent import AgentToken
from app.schemas.connections import TokenCreate
from app.services.agents import AgentServices
from tests.agent_support import bearer, issue_token
from tests.notes_support import run_sql
from tests.test_mcp import rpc


FORMAT = re.compile(r'^phm_pat_[a-z2-7]{12}_[A-Za-z0-9_-]{43}$')

API = '/api/v1/connections/tokens'


def stored_tokens(client: TestClient) -> str:
    """
    Every stored token row, as text.
    """

    return repr(run_sql(client, 'SELECT * FROM agent_tokens'))


def expire(client: TestClient, token_id: int) -> None:
    """
    Move a token's expiry into the past.
    """

    async def update() -> None:
        """
        Set the expiry through the model, so any database takes it.
        """

        async with client.app.state.container.session_factory() as session:
            token = await session.get(AgentToken, token_id)
            token.expires_at = datetime(2020, 1, 1, tzinfo=timezone.utc)

            await session.commit()

    client.portal.call(update)


def test_create_shows_the_token_once_and_stores_only_a_digest(client: TestClient, workspace: dict) -> None:
    """
    The plaintext is in the create response only (no-store); lists, reads
    and the database never hold it.
    """

    response = client.post(API, json={'name': 'Claude Code', 'description': 'laptop'})
    issued = response.json()
    secret = issued['plaintext'][len('phm_pat_') + 13:]

    assert response.status_code == 201
    assert len(secret) == 43
    assert response.headers['cache-control'] == 'no-store'
    assert FORMAT.match(issued['plaintext'])
    assert issued['token']['preset'] == 'read_only'
    assert issued['token']['status'] == 'active' and issued['token']['expires_at'] is None

    listed = client.get(API).text + client.get(f'{API}/{issued["token"]["id"]}').text

    assert secret not in listed and issued['plaintext'] not in listed
    assert issued['token']['prefix'] in listed

    rows = stored_tokens(client)

    assert secret not in rows and issued['plaintext'] not in rows


def test_create_validates_grants_and_expiry(client: TestClient, workspace: dict) -> None:
    """
    Unknown grants, inapplicable actions, an unknown preset and a past expiry are refused.
    """

    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()

    for body in (
        {'name': 'x', 'grants': {'sensitive': ['create']}},
        {'name': 'x', 'grants': {'shell': ['execute']}},
        {'name': 'x', 'preset': 'root'},
        {'name': 'x', 'expires_at': past},
    ):
        assert client.post(API, json=body).status_code == 422, body


def test_connections_api_is_user_only(client: TestClient) -> None:
    """
    Requests with a bearer token or MCP headers are refused, and the
    services refuse inside an agent call.
    """

    plaintext, token = issue_token(client)

    for headers in (bearer(plaintext), {'Authorization': 'Basic eDp5'}, {'Mcp-Protocol-Version': '2025-06-18'}):
        for method, path in (('GET', API), ('POST', API), ('POST', f'{API}/{token["id"]}/revoke'), ('GET', '/api/v1/connections/activity')):
            response = client.request(method, path, headers=headers, json={'name': 'mine'})

            assert response.status_code == 403
            assert response.json()['error']['code'] == 'agent_token' or response.json()['error']['details'] == {'setting': 'connections'}

    async def as_agent() -> list:
        """
        Every management use case, called on an agent's behalf.
        """

        container = client.app.state.container
        refused = []

        async with container.session_factory() as session:
            services = AgentServices(session, container.bus, container.agents)

            with agent_call():
                for call in (
                    lambda: services.tokens.create(TokenCreate(name='x')),
                    lambda: services.tokens.revoke(token['id']),
                    lambda: services.tokens.rotate(token['id']),
                ):
                    try:
                        await call()

                    except PermissionDeniedError as error:
                        refused.append(error.code)

        return refused

    assert client.portal.call(as_agent) == ['permission_denied'] * 3
    assert client.get(f'{API}/{token["id"]}').json()['status'] == 'active'


def test_expired_token_is_refused(client: TestClient) -> None:
    """
    A token past its expiry gets 401 token_expired.
    """

    soon = datetime.now(timezone.utc) + timedelta(days=7)
    plaintext, token = issue_token(client, expires_at=soon)

    assert rpc(client, 'tools/list', token=plaintext).status_code == 200

    expire(client, token['id'])

    response = rpc(client, 'tools/list', token=plaintext)

    assert response.status_code == 401
    assert response.json()['error']['code'] == 'token_expired'
    assert client.get(f'{API}/{token["id"]}').json()['status'] == 'expired'


def test_rotate_revokes_the_old_secret_and_keeps_the_agent(client: TestClient) -> None:
    """
    Rotation issues a new secret with the same grants; the old one is
    refused at once and the agent moves to the new token.
    """

    plaintext, token = issue_token(client, preset='research_assistant')

    assert rpc(client, 'initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'codex'}}, token=plaintext).status_code == 200

    response = client.post(f'{API}/{token["id"]}/rotate')
    rotated = response.json()

    assert response.headers['cache-control'] == 'no-store'
    assert rotated['plaintext'] != plaintext and rotated['token']['rotated_from_id'] == token['id']
    assert rotated['token']['grants'] == token['grants'] and rotated['token']['preset'] == 'research_assistant'

    old = rpc(client, 'tools/list', token=plaintext)

    assert old.status_code == 401 and old.json()['error']['code'] == 'token_revoked'
    assert rpc(client, 'tools/list', token=rotated['plaintext']).status_code == 200

    agents = client.get('/api/v1/connections/agents').json()

    assert [(agent['implementation'], agent['token_id']) for agent in agents] == [('codex', rotated['token']['id'])]
    assert client.get(f'{API}/{token["id"]}').json()['revoked_reason'] == 'rotated'
    assert client.post(f'{API}/{token["id"]}/rotate').status_code == 409


def test_revoke_applies_to_the_next_request(client: TestClient) -> None:
    """
    Revocation is immediate, idempotent and audited; a revoked token
    cannot be edited.
    """

    plaintext, token = issue_token(client)

    assert rpc(client, 'tools/list', token=plaintext).status_code == 200
    assert client.post(f'{API}/{token["id"]}/revoke').json()['status'] == 'revoked'
    assert client.post(f'{API}/{token["id"]}/revoke').json()['revoked_reason'] == 'user'

    response = rpc(client, 'tools/list', token=plaintext)

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers['www-authenticate']
    assert client.patch(f'{API}/{token["id"]}', json={'name': 'again'}).status_code == 409

    operations = [row['operation'] for row in client.get('/api/v1/connections/activity').json()['items']]

    assert 'token.revoke' in operations and 'authenticate' in operations


def test_edit_changes_grants_and_expiry(client: TestClient, workspace: dict) -> None:
    """
    Name, description, grants, workspace and expiry change; the next request
    uses the new grants.
    """

    client.patch('/api/v1/workspace', json={'name': 'Other', 'target_domain': 'other.test'})
    plaintext, token = issue_token(client)

    changed = client.patch(f'{API}/{token["id"]}', json={
        'name':        'Renamed',
        'description': 'notes only',
        'grants':      {'notes': ['read', 'create']},
        'expires_at':  None,
    }).json()

    assert changed['name'] == 'Renamed' and changed['description'] == 'notes only'
    assert changed['grants'] == {'notes': ['read', 'create']} and changed['preset'] is None

    listed = rpc(client, 'tools/call', {'name': 'note_list', 'arguments': {}}, token=plaintext).json()['result']

    assert not listed.get('isError')

    refused = rpc(client, 'tools/call', {'name': 'finding_list', 'arguments': {}}, token=plaintext).json()['result']

    assert refused['isError'] and 'findings.read' in refused['content'][0]['text']
