"""
MCP payload tool tests: the tools and their hints, agent provenance,
redaction of item values by the MCP policy, refusal of masked values, and
workspace isolation, all against the same records the REST API serves.
"""

from typing import Any, List

from fastapi.testclient import TestClient
from mcp import Client

from tests.payloads_support import base, create, seed_flow, values
from tests.test_mcp import tool, tool_error
from tests.test_mcp_redaction import set_policy


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'

SESSION = 's3cr3t-session-value'


def test_payload_tools_carry_hints(client: TestClient) -> None:
    """
    Reading tools are read-only, removing tools destructive.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    for name in ('payload_collection_list', 'payload_collection_get', 'payload_items_list', 'payload_import_preview', 'payload_export', 'payload_categories'):
        assert tools[name].annotations.read_only_hint is True

    for name in ('payload_collection_delete', 'payload_items_delete', 'payload_items_normalize'):
        assert tools[name].annotations.destructive_hint is True

    for name in ('payload_collection_update', 'payload_collection_archive', 'payload_items_update'):
        assert tools[name].annotations.idempotent_hint is True

    assert tools['payload_items_append'].input_schema['required'] == ['collection_id', 'items']


def test_agent_workflow_matches_rest_and_records_actor(client: TestClient, workspace: dict) -> None:
    """
    Collections and items an agent creates are the REST records, marked
    `actor: agent`; import, duplicate, archive and delete work as in REST.
    """

    collection = tool(client, 'payload_collection_create', name='Agent list', category='sqli', tags=['Blind'])

    assert collection['actor'] == 'agent' and collection['tags'] == ['blind']

    preview = tool(client, 'payload_import_preview', content="' OR 1=1--;;\" OR \"\"=\";;", separator='custom', delimiter=';;')

    assert preview['items'] == ["' OR 1=1--", '" OR ""="'] and preview['count'] == 2

    imported = tool(client, 'payload_import', collection_id=collection['id'], content='a\nb\na\n', dedupe=True)

    assert imported['imported'] == 2 and imported['skipped_duplicates'] == 1

    appended = tool(client, 'payload_items_append', collection_id=collection['id'], items=['  c  '])

    assert appended['collection']['item_count'] == 3

    rest_items = client.get(f'{base()}/collections/{collection["id"]}/items').json()['items']

    assert [item['value'] for item in rest_items] == ['a', 'b', '  c  ']
    assert {item['actor'] for item in rest_items} == {'agent'}

    edited = tool(client, 'payload_items_update', collection_id=collection['id'], edits=[{'id': rest_items[0]['id'], 'value': 'A'}])

    assert edited['affected'] == 1
    assert tool(client, 'payload_items_normalize', collection_id=collection['id'], trim=True)['affected'] == 1
    assert values(client, collection) == ['A', 'b', 'c']

    listed = tool(client, 'payload_collection_list')

    assert [item['id'] for item in listed if item['origin'] != 'builtin'] == [collection['id']]
    assert tool(client, 'payload_categories')['in_use'] == ['sqli']

    copy = tool(client, 'payload_collection_duplicate', collection_id=collection['id'])

    assert copy['item_count'] == 3
    assert tool(client, 'payload_collection_archive', collection_id=collection['id'])['archived'] is True
    assert tool_error(client, 'payload_items_append', collection_id=collection['id'], items=['x'])['code'] == 'invalid_state'
    assert tool(client, 'payload_collection_update', collection_id=copy['id'], name='Renamed')['name'] == 'Renamed'

    deleted = tool(client, 'payload_items_delete', collection_id=copy['id'], ranges=[{'start': 0, 'end': 2}])

    assert deleted['affected'] == 2
    assert tool(client, 'payload_collection_delete', collection_id=copy['id']) == {'deleted': copy['id']}
    assert tool_error(client, 'payload_collection_get', collection_id=copy['id'])['code'] == 'not_found'


def test_item_values_are_redacted_by_the_mcp_policy(client: TestClient, workspace: dict) -> None:
    """
    Values lifted from captured traffic are masked whole for agents, token
    formats elsewhere are masked, ordinary payloads pass; REST returns
    values as stored; the user's policy can reveal them.
    """

    flow_id = seed_flow(client)
    collection = create(client, 'Mixed')
    url = f'{base()}/collections/{collection["id"]}/items'

    client.post(url, json={'text': SESSION, 'source': {'kind': 'flow', 'id': flow_id, 'part': 'request_headers'}})
    client.post(url, json={'items': [f'Bearer {JWT}', '<script>alert(1)</script>']})

    page = tool(client, 'payload_items_list', collection_id=collection['id'])
    shown = [item['value'] for item in page['items']]

    assert page['redacted'] is True
    assert shown[0] == f'•••••••• (captured, {len(SESSION)} chars)'
    assert JWT not in shown[1] and shown[1].startswith('Bearer ')
    assert shown[2] == '<script>alert(1)</script>'
    assert page['items'][0]['source']['flow_id'] == flow_id

    exported = tool(client, 'payload_export', collection_id=collection['id'], format='json')

    assert SESSION not in exported['content'] and JWT not in exported['content']
    assert exported['redacted'] is True and exported['clipped'] is False

    assert SESSION in values(client, collection)
    assert SESSION in client.get(f'{base()}/collections/{collection["id"]}/export').text

    assert tool_error(client, 'payload_items_list', collection_id=collection['id'], reveal_secrets=True)['code'] == 'permission_denied'

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': True})

    revealed = tool(client, 'payload_items_list', collection_id=collection['id'], reveal_secrets=True)

    assert revealed['redacted'] is False and revealed['items'][0]['value'] == SESSION

    set_policy(client, mcp={'mode': 'reveal', 'allow_reveal_argument': False})

    assert SESSION in tool(client, 'payload_export', collection_id=collection['id'])['content']


def test_masked_values_are_refused_and_export_is_clipped(client: TestClient, workspace: dict) -> None:
    """
    An agent cannot store a redaction placeholder as a payload; long
    exports are cut at max_chars and flagged.
    """

    collection = create(client, 'Masks')
    masked = '•••••••• (captured, 20 chars)'

    assert tool_error(client, 'payload_items_append', collection_id=collection['id'], items=['ok', masked])['code'] == 'invalid_value'
    assert tool_error(client, 'payload_import', collection_id=collection['id'], content=masked)['code'] == 'invalid_value'
    assert values(client, collection) == []

    tool(client, 'payload_items_append', collection_id=collection['id'], items=[f'value-{n}' for n in range(100)])

    clipped = tool(client, 'payload_export', collection_id=collection['id'], max_chars=50)

    assert clipped['clipped'] is True and len(clipped['content']) == 50
