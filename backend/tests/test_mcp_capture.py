"""
MCP capture and retention tools: read tools agree with REST, prune is a
preview only for agents, and agents can reach neither the retention
policy nor the prune endpoint, directly or through replay.
"""

import json

from typing import Any, List

import pytest

from fastapi.testclient import TestClient
from mcp import Client

from app.core.exceptions import PermissionDeniedError
from app.core.redaction import agent_call
from app.core.workstation import refuse_workstation_control
from app.schemas.retention import RetentionPolicy
from app.services.capture import RetentionService
from tests.agent_support import issue_token
from tests.annotations_support import seed_flows, scoped_workspace, workspace_url
from tests.capture_support import API, put_capture, stored_flows
from tests.test_mcp import rpc, tool


def test_tools_are_read_only(client: TestClient) -> None:
    """
    Every capture and retention tool is hinted read-only: an agent call
    never deletes or changes anything.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    for name in ('proxy_capture_get', 'proxy_retention_get', 'flow_stats', 'flow_prune'):
        assert tools[name].annotations.read_only_hint is True

    assert 'required' not in tools['flow_prune'].input_schema


def test_read_tools_match_rest(client: TestClient) -> None:
    """
    Capture settings, the retention policy and statistics read through
    MCP are the ones REST serves.
    """

    scoped_workspace(client)
    seed_flows(client, [{'response_body': b'abc'}])
    put_capture(client, exclude_static=True)
    client.put(f'{API}/proxy/retention', json={'max_flows': 50})

    assert tool(client, 'proxy_capture_get') == client.get(f'{API}/proxy/capture').json()
    assert tool(client, 'proxy_retention_get') == client.get(f'{API}/proxy/retention').json()
    assert tool(client, 'flow_stats') == client.get(f'{workspace_url()}/flows/stats').json()


def test_agents_preview_and_prune_with_the_delete_grant(client: TestClient) -> None:
    """
    flow_prune only previews; flow_prune_apply deletes and needs
    http_evidence.delete: refused without it, done with Full access.
    """

    scoped_workspace(client)
    seed_flows(client, [{} for _ in range(5)])

    preview = tool(client, 'flow_prune', max_flows=2)

    assert preview['dry_run'] is True and preview['deleted'] == 3 and preview['limits']['max_flows'] == 2
    assert len(stored_flows(client)) == 5

    reader, _token = issue_token(client, preset='research_assistant')
    refused = rpc(client, 'tools/call', {'name': 'flow_prune_apply', 'arguments': {'max_flows': 2}}, token=reader).json()['result']

    assert json.loads(refused['content'][0]['text'])['error']['code'] == 'permission_denied'
    assert len(stored_flows(client)) == 5

    applied = tool(client, 'flow_prune_apply', max_flows=2)

    assert applied['dry_run'] is False and applied['deleted'] == 3
    assert len(stored_flows(client)) == 2


def test_agents_cannot_change_the_policy(client: TestClient) -> None:
    """
    Inside an agent call the retention policy cannot be saved.
    """

    async def change() -> None:
        """
        Try to save a policy as an agent.
        """

        async with client.app.state.container.session_factory() as session:
            with agent_call():
                await RetentionService(session, client.app.state.container.bus).replace(RetentionPolicy(enabled=True, max_flows=1))

    with pytest.raises(PermissionDeniedError):
        client.portal.call(change)

    assert client.get(f'{API}/proxy/retention').json()['policy']['enabled'] is False


def test_replay_cannot_reach_retention_or_prune_endpoints() -> None:
    """
    An agent cannot drive the retention policy or a prune through the
    replay tool on a loopback address, nor any other path of the API;
    the same paths on another host stay allowed.
    """

    for url in (
        'http://127.0.0.1:8000/api/v1/proxy/retention',
        'http://localhost:8000/api/v1/workspace/1/flows/prune',
        'http://[::1]:8000/api/v1/workspace/7/flows/prune/',
    ):
        with pytest.raises(PermissionDeniedError):
            refuse_workstation_control(url, '/api/v1')

    with pytest.raises(PermissionDeniedError):
        refuse_workstation_control('http://127.0.0.1:8000/api/v1/workspace/1/flows/stats', '/api/v1')

    refuse_workstation_control('http://127.0.0.1:8000/app/workspace/1', '/api/v1')
    refuse_workstation_control('https://target.test/api/v1/workspace/1/flows/prune', '/api/v1')


def test_agents_cannot_reach_the_api_by_any_spelling_of_this_machine() -> None:
    """
    Token minting, other workspace and purges stay out of reach: encoded or
    dotted paths, mapped and unspecified addresses, names that resolve
    here and this machine's own interface addresses are all refused.
    """

    import socket

    from app.core.workstation import interface_addresses

    urls = [
        'http://127.0.0.1:8000/api/v1/connections/tokens',
        'http://127.0.0.2:8000/api/v1/workspace/2/files',
        'http://0.0.0.0:8000/api/v1/workspace/1/files/3/purge',
        'http://[::ffff:127.0.0.1]:8000/api/v1/connections/tokens',
        'http://127.0.0.1:8000/api%2Fv1/connections/tokens',
        'http://127.0.0.1:8000/static/../api/v1/connections/tokens',
        'http://127.0.0.1:8000//api//v1/connections/tokens',
        'http://127.0.0.1:8000/mcp',
        'http://localhost.:8000/api/v1/settings/redaction',
    ]

    try:
        socket.getaddrinfo(socket.gethostname(), None)
        urls.append(f'http://{socket.gethostname()}:8000/api/v1/connections/tokens')

    except OSError:
        pass

    urls += [f'http://[{address}]:8000/api/v1/connections/tokens' if ':' in address else f'http://{address}:8000/api/v1/connections/tokens' for address in interface_addresses()]

    for url in urls:
        with pytest.raises(PermissionDeniedError):
            refuse_workstation_control(url, '/api/v1')

    refuse_workstation_control('https://target.test/api/v1/connections/tokens', '/api/v1')
