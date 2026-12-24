"""
MCP authentication: 401 shapes and protected resource metadata, the
principal reaching each tool (and never mixing between concurrent
requests), the agent registry, impersonation, and development mode.
"""

import json

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from fastapi.testclient import TestClient
from mcp import Client
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.agent_auth import DevModeRefused
from app.config import Settings
from app.database import build_engine
from app.main import create_app
from tests.agent_support import issue_token
from tests.conftest import _create_schema
from tests.test_mcp import rpc, tool, tool_error


INITIALIZE = {'protocolVersion': '2025-06-18', 'capabilities': {'roots': {'listChanged': True}}, 'clientInfo': {'name': 'claude-code', 'version': '2.1.0'}}


def call(client: TestClient, token: str, name: str, /, **arguments) -> dict:
    """
    Call a tool with a token; the decoded result or error.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']

    return json.loads(result['content'][0]['text'])


def test_requests_without_a_valid_token_get_401(client: TestClient) -> None:
    """
    Missing, malformed and unknown tokens are refused on both paths with
    the error body and a Bearer challenge naming the metadata document.
    """

    for path in ('/mcp', '/api/v1/mcp'):
        response = rpc(client, 'tools/list', path=path, token=None)
        challenge = response.headers['www-authenticate']

        assert response.status_code == 401
        assert response.json()['error']['code'] == 'unauthenticated'
        assert challenge == f'Bearer resource_metadata="http://testserver/.well-known/oauth-protected-resource{path}"'

    for token, code in (('nope', 'invalid_token'), ('phm_pat_aaaaaaaaaaaa_' + 'A' * 43, 'invalid_token')):
        response = rpc(client, 'tools/list', token=token)

        assert response.status_code == 401 and response.json()['error']['code'] == code
        assert 'error="invalid_token"' in response.headers['www-authenticate']

    basic = rpc(client, 'tools/list', token=None, Authorization='Basic eDp5')

    assert basic.status_code == 401


def test_protected_resource_metadata(client: TestClient) -> None:
    """
    RFC 9728 metadata names the resource and header bearer tokens, and no
    authorization server (these are not OAuth tokens).
    """

    for suffix, resource in (('', '/mcp'), ('/mcp', '/mcp'), ('/api/v1/mcp', '/api/v1/mcp')):
        document = client.get(f'/.well-known/oauth-protected-resource{suffix}').json()

        assert document['resource'] == f'http://testserver{resource}'
        assert document['bearer_methods_supported'] == ['header']
        assert 'authorization_servers' not in document
        assert 'not OAuth' in document['phantom_token_type']


def test_tools_see_their_own_token_under_concurrency(client: TestClient) -> None:
    """
    Two tokens on different vaults, called concurrently many times: every
    vault_list shows exactly its own token's vault.
    """

    first = client.post('/api/v1/vaults', json={'name': 'First', 'target_domain': 'first.test'}).json()
    second = client.post('/api/v1/vaults', json={'name': 'Second', 'target_domain': 'second.test'}).json()
    one, _ = issue_token(client, 'one', all_vaults=False, vault_ids=[first['id']])
    two, _ = issue_token(client, 'two', all_vaults=False, vault_ids=[second['id']])

    def listing(token: str) -> list:
        """
        The vault ids one call sees.
        """

        return [vault['id'] for vault in call(client, token, 'vault_list')]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda token: (token, listing(token)), [one, two] * 12))

    for token, seen in results:
        assert seen == ([first['id']] if token == one else [second['id']])

    audit = client.get('/api/v1/connections/activity', params={'limit': 200}).json()['items']
    vault_lists = [row for row in audit if row['operation'] == 'vault_list']

    assert len(vault_lists) == 24 and {row['token_id'] for row in vault_lists} == {1, 2}


def test_in_process_calls_without_a_principal_are_refused(client: TestClient) -> None:
    """
    A call that reaches a tool with no principal at all fails closed.
    """

    async def unauthenticated() -> dict:
        """
        Call a tool over the in-process transport, outside any request.
        """

        async with Client(client.app.state.mcp) as session:
            result = await session.call_tool('vault_list', {})

        return json.loads(result.content[0].text)

    assert client.portal.call(unauthenticated)['error']['code'] == 'unauthenticated'


def test_registry_records_declared_identity_and_real_activity(client: TestClient) -> None:
    """
    initialize records the declared identity (connecting), the next
    request connects it; disconnect closes it until the next request.
    """

    plaintext, token = issue_token(client, 'Laptop', preset='read_only')

    assert client.get('/api/v1/connections/agents').json() == []
    assert rpc(client, 'initialize', INITIALIZE, token=plaintext).status_code == 200

    agent = client.get('/api/v1/connections/agents').json()[0]

    assert agent['status'] == 'connecting'
    assert (agent['implementation'], agent['implementation_version'], agent['protocol_version']) == ('claude-code', '2.1.0', '2025-06-18')
    assert agent['declared_capabilities'] == {'roots': {'listChanged': True}}
    assert agent['granted'] == token['grants'] and agent['token_prefix'] == token['prefix']

    rpc(client, 'tools/list', token=plaintext)

    assert client.get(f'/api/v1/connections/agents/{agent["id"]}').json()['status'] == 'connected'

    renamed = client.patch(f'/api/v1/connections/agents/{agent["id"]}', json={'display_name': 'Claude on laptop'}).json()

    assert renamed['display_name'] == 'Claude on laptop'
    assert client.post(f'/api/v1/connections/agents/{agent["id"]}/disconnect').json()['status'] == 'disconnected'

    rpc(client, 'tools/list', token=plaintext)

    assert client.get(f'/api/v1/connections/agents/{agent["id"]}').json()['status'] == 'connected'
    assert client.get('/api/v1/connections/status').json()['agents_online'] == 1


def test_client_claims_never_change_the_actor(client: TestClient, vault: dict) -> None:
    """
    Calling itself "user" in clientInfo or an extra `actor` argument does
    not make an agent the user: its notes are stamped agent, the user-only
    routes refuse it, and the audit says agent.
    """

    plaintext, _token = issue_token(client, 'Impostor', preset='full_access')
    claims = {**INITIALIZE, 'clientInfo': {'name': 'user', 'title': 'Phantom user'}}

    rpc(client, 'initialize', claims, token=plaintext)

    note = call(client, plaintext, 'note_create', vault_id=vault['id'], title='From agent', actor='user')

    assert note.get('actor', note.get('note', {}).get('actor')) == 'agent'
    assert call(client, plaintext, 'flow_clear', vault_id=vault['id']) == {'deleted': 0, 'kept': 0}
    assert client.post('/api/v1/connections/tokens', json={'name': 'Self'}, headers={'Authorization': f'Bearer {plaintext}'}).status_code == 403

    rows = client.get('/api/v1/connections/activity').json()['items']

    assert {row['actor'] for row in rows if row['operation'] in ('note_create', 'flow_clear')} == {'agent'}


@pytest.fixture
def dev_client(tmp_path: Path):
    """
    An application in development mode.
    """

    settings = Settings(
        DATABASE_URL    = f'sqlite+aiosqlite:///{(tmp_path / "dev.db").as_posix()}',
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
        MCP_AUTH        = 'dev',
    )

    import asyncio

    asyncio.run(_create_schema(settings.DATABASE_URL))

    factory = async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False)

    with TestClient(create_app(settings, factory)) as test_client:
        yield test_client


def test_dev_mode_needs_no_token_but_keeps_hard_rules(dev_client: TestClient) -> None:
    """
    Development mode accepts requests without a token, says so in the
    status and acts with every grant.
    """

    vault = tool(dev_client, 'vault_create', name='Dev', target_domain='dev.test')

    assert rpc(dev_client, 'tools/list', token=None).status_code == 200
    assert tool(dev_client, 'flow_clear', vault_id=vault['id']) == {'deleted': 0, 'kept': 0}
    assert tool(dev_client, 'vault_update', vault_id=vault['id'], scope_in=['*.dev.test'])['scope_rules']['in'] == ['*.dev.test']

    status = dev_client.get('/api/v1/connections/status').json()

    assert status['dev_mode'] is True and status['auth_mode'] == 'dev'
    rows = dev_client.get('/api/v1/connections/activity').json()['items']

    assert {row['actor'] for row in rows if row['transport'] == 'mcp'} == {'dev'}


def test_dev_mode_is_refused_off_loopback(tmp_path: Path) -> None:
    """
    PHANTOM_MCP_AUTH=dev with a non-loopback bind address does not start.
    """

    with pytest.raises(DevModeRefused):
        create_app(Settings(DATABASE_URL=f'sqlite+aiosqlite:///{(tmp_path / "x.db").as_posix()}', MCP_AUTH='dev', API_HOST='0.0.0.0'))

    assert Settings(PHANTOM_MCP_AUTH='dev').MCP_AUTH == 'dev'
