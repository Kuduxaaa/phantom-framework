"""
MCP note tool tests: the tools and their hints, agent provenance, the MCP
redaction policy on bodies and labels, placeholders refused on write,
appending to a journal without losing stored credentials, backlinks and
workspace isolation.
"""

from typing import Any, List

from fastapi.testclient import TestClient
from mcp import Client

from tests.annotations_support import seed_flows
from tests.notes_support import JWT, create, folder, read, stored_body
from tests.test_mcp import tool, tool_error
from tests.test_mcp_redaction import set_policy


def test_note_tools_carry_hints(client: TestClient) -> None:
    """
    Reading tools are read-only; writers are neither read-only nor
    destructive.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    for name in ('note_list', 'note_get', 'note_backlinks', 'note_graph', 'note_folder_list', 'note_templates'):
        assert tools[name].annotations.read_only_hint is True

    for name in ('note_create', 'note_update'):
        assert tools[name].annotations.read_only_hint is False and tools[name].annotations.destructive_hint is False

    assert tools['note_update'].input_schema['required'] == ['note_id']


def test_agent_notes_match_rest_and_record_actor(client: TestClient, workspace: dict) -> None:
    """
    Notes an agent creates and changes are the REST records, marked
    `actor: agent`; folder 0 moves a note to the top level.
    """

    shelf = folder(client, 'shelf')
    templates = tool(client, 'note_templates')['templates']
    created = tool(client, 'note_create', template='hypothesis', folder_id=shelf['id'])
    filed = tool(client, 'note_list', folder_id=shelf['id'])
    moved = tool(client, 'note_update', note_id=created['id'], folder_id=0, title='Agent hypothesis')
    folders = tool(client, 'note_folder_list')['folders']

    assert [item['name'] for item in templates][0] == 'journal'
    assert created['actor'] == 'agent' and created['template'] == 'hypothesis' and '## Test plan' in created['body']
    assert [item['id'] for item in filed['items']] == [created['id']]
    assert moved['folder_id'] is None and moved['title'] == 'Agent hypothesis'
    assert read(client, created['id'])['actor'] == 'agent' and folders[0]['name'] == 'shelf'


def test_bodies_and_labels_are_redacted_and_reveal_follows_policy(client: TestClient, workspace: dict) -> None:
    """
    Titles, bodies, excerpts and reference labels reach agents masked;
    reveal_secrets is refused unless the user allowed it.
    """

    flow_id = seed_flows(client, [{'path': f'/reset/{JWT}'}])[0]
    note = create(client, title='Token', body=f'Bearer {JWT}\n[[flow:{flow_id}]]')

    fetched = tool(client, 'note_get', note_id=note['id'])
    listed = tool(client, 'note_list', search='bearer')
    backlinks = tool(client, 'note_backlinks', kind='flow', object_id=flow_id)
    graph = tool(client, 'note_graph')
    denied = tool_error(client, 'note_get', note_id=note['id'], reveal_secrets=True)

    assert JWT not in str([fetched, listed, backlinks, graph]) and fetched['redacted'] is True
    assert '••••' in fetched['body'] and '••••' in fetched['links'][0]['label']
    assert denied['code'] == 'permission_denied'

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': True}, export={'mode': 'redact'})

    revealed = tool(client, 'note_get', note_id=note['id'], reveal_secrets=True)

    assert revealed['redacted'] is False and JWT in revealed['body']


def test_placeholders_are_refused_and_append_keeps_stored_secrets(client: TestClient, workspace: dict) -> None:
    """
    A body, title or append copied from a redacted read is refused; append
    adds a paragraph without touching the stored credential; body and
    append together are refused.
    """

    note = create(client, title='Journal', body=f'Cookie: session={JWT}')
    masked = tool(client, 'note_get', note_id=note['id'])['body']

    for field, value in (('body', masked), ('append', masked), ('title', '•••••••• (secret, 5 chars)')):
        error = tool_error(client, 'note_update', note_id=note['id'], **{field: value})

        assert error['code'] == 'invalid_value' and error['details'] == {'field': field}

    refused = tool_error(client, 'note_create', body=masked)
    both = tool_error(client, 'note_update', note_id=note['id'], body='x', append='y')
    appended = tool(client, 'note_update', note_id=note['id'], append='10:42 replayed with admin cookie')

    assert refused['details'] == {'field': 'body'} and both['details'] == {'field': 'append'}
    assert stored_body(client, note['id']) == f'Cookie: session={JWT}\n\n10:42 replayed with admin cookie'
    assert appended['actor'] == 'agent' and JWT not in appended['body']
