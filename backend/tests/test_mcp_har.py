"""
MCP HAR tools: exports redacted by the MCP policy (never the export
policy), bounded by limit and per-body clipping, imports with dry run,
agent actor and masked preview URLs, and tool hints.
"""

import json

from typing import Any, List

from fastapi.testclient import TestClient
from mcp import Client

from tests.annotations_support import seed_flows, scoped_workspace
from tests.har_support import SECRET, TOKEN, entry, har, history, set_export
from tests.payloads_support import events
from tests.test_har_export import secret_flow
from tests.test_mcp import rpc, tool, tool_error
from tests.test_mcp_redaction import set_policy


def test_har_tools_carry_hints(client: TestClient) -> None:
    """
    The export is read-only; the import changes state.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    assert tools['flow_export_har'].annotations.read_only_hint is True
    assert tools['flow_import_har'].annotations.read_only_hint is False
    assert tools['flow_import_har'].input_schema['required'] == ['content']


def test_export_follows_the_mcp_policy_not_the_export_policy(client: TestClient, workspace: dict) -> None:
    """
    An agent's export is redacted while the MCP policy redacts, even when
    the user's export policy reveals; when the MCP policy reveals, it is
    not redacted, even when the export policy redacts.
    """

    seed_flows(client, [secret_flow()])
    set_export(client, 'reveal')

    masked = tool(client, 'flow_export_har')

    assert masked['redacted'] is True and masked['har']['log']['_phantom']['redacted'] is True
    assert SECRET not in json.dumps(masked) and TOKEN not in json.dumps(masked)
    assert tool_error(client, 'flow_export_har', reveal_secrets=True)['code'] == 'permission_denied'

    set_export(client, 'redact')
    set_policy(client, mcp={'mode': 'reveal', 'allow_reveal_argument': False})

    revealed = tool(client, 'flow_export_har')

    assert revealed['redacted'] is False and SECRET in json.dumps(revealed)


def test_export_is_bounded(client: TestClient, workspace: dict) -> None:
    """
    `limit` keeps the newest flows (written oldest first) and flags
    `more`; bodies over max_body_bytes are clipped and marked.
    """

    ids = seed_flows(client, [
        {'path': f'/{index}', 'response_headers': [['Content-Type', 'text/plain']], 'response_body': b'x' * 100, 'response_size': 100}
        for index in range(5)
    ])

    result = tool(client, 'flow_export_har', limit=2, max_body_bytes=10)
    log = result['har']['log']
    item = log['entries'][0]

    assert [entry['_phantom']['flow_id'] for entry in log['entries']] == ids[-2:]
    assert log['_phantom']['count'] == 2 and log['_phantom']['more'] is True
    assert item['response']['content']['text'] == 'x' * 10 and item['_phantom']['clipped']['response'] is True
    assert 'clipped' in item['comment']

    everything = tool(client, 'flow_export_har', ids=[ids[0]])

    assert everything['har']['log']['_phantom']['more'] is False and len(everything['har']['log']['entries']) == 1
    refused = rpc(client, 'tools/call', {'name': 'flow_export_har', 'arguments': {'limit': 500}})

    assert refused.json()['result']['isError'] is True


def test_import_with_dry_run_and_agent_actor(client: TestClient) -> None:
    """
    An agent previews and imports HAR text; the import is announced with
    `actor: agent`, and preview URLs are masked by the MCP policy.
    """

    scoped_workspace(client)
    content = json.dumps(har(entry(url=f'https://a.test/cb?access_token={SECRET}'), entry(request={'url': 'nope'})))

    preview = tool(client, 'flow_import_har', content=content, dry_run=True)

    assert preview['dry_run'] is True and preview['valid'] == 1 and preview['skipped'] == 1
    assert SECRET not in preview['preview'][0]['url'] and preview['redacted'] is True
    assert history(client) == []

    subscription = client.app.state.container.bus.subscribe()
    result = tool(client, 'flow_import_har', content=content, in_scope_only=True)
    announced = [event for event in events(client, subscription) if event['type'] == 'proxy.imported']
    subscription.close()

    assert result['imported'] == 1 and announced[0]['data']['actor'] == 'agent'
    assert [flow['source'] for flow in history(client)] == ['import']
    assert tool_error(client, 'flow_import_har', content='{"log": 1}')['code'] == 'invalid_value'


def test_redacted_mcp_har_omits_unreadable_bodies(client: TestClient, workspace: dict) -> None:
    seed_flows(client, [secret_flow(
        response_headers=[['Content-Encoding', 'gzip']],
        response_body=b'unreadable stored bytes',
    )])
    item = tool(client, 'flow_export_har')['har']['log']['entries'][0]
    assert item['_phantom']['body_omitted'] == {'request': False, 'response': True}
    assert 'text' not in item['response']['content']
    assert 'text' in item['request']['postData']
