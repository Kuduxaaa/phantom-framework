"""
The comparison MCP tools: an agent saves a comparison of two flows,
lists and reads it redacted, and cannot change or delete comparisons.
"""

import json

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows
from tests.comparer_support import call, comparisons_url
from tests.test_mcp import EXPECTED_TOOLS, tool, tool_error
from tests.websocket_support import TOKEN


def test_agent_saves_and_reads_comparisons_redacted(client: TestClient, workspace: dict) -> None:
    """
    comparison_create records actor agent; list and get mask credentials
    in titles, notes and paths; unknown flows are not found.
    """

    left, right = seed_flows(client, [
        {'path': f'/reset/{TOKEN}', 'status_code': 200},
        {'path': '/reset/other', 'status_code': 410},
    ])

    created = tool(client, 'comparison_create', left_flow_id=left, right_flow_id=right, note=f'Bearer {TOKEN}', part='request')
    listed = tool(client, 'comparison_list')
    fetched = tool(client, 'comparison_get', comparison_id=created['id'])
    missing = tool_error(client, 'comparison_create', left_flow_id=left, right_flow_id=987_654)
    stored = call(client, 'GET', f'{comparisons_url()}/{created["id"]}')

    outputs = json.dumps([created, listed, fetched])

    assert TOKEN not in outputs and created['redacted'] is True and listed['redacted'] is True
    assert created['actor'] == 'agent' and created['title'] == f'Flow {left} vs flow {right}' and created['options']['part'] == 'request'
    assert [item['id'] for item in listed['comparisons']] == [created['id']] and fetched['right']['status_code'] == 410
    assert missing['code'] == 'not_found' and TOKEN in stored['note'] and TOKEN in stored['left']['path']


def test_agents_have_no_destructive_comparison_tools() -> None:
    """
    Only list, get and create are exposed to agents.
    """

    assert {name for name in EXPECTED_TOOLS if name.startswith('comparison_')} == {'comparison_list', 'comparison_get', 'comparison_create'}
