"""
The access-check tools over MCP: an agent runs a check, reads the matrix
and records a finding, within its grants and with paths redacted by the
policy.
"""

import json

import pytest

from tests.access_support import capture, make_account, practice_app
from tests.agent_support import issue_token
from tests.test_mcp import rpc


def call(client, token, name, **arguments):
    """
    Call a tool and decode its single result.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']
    payload = json.loads(result['content'][0]['text'])

    assert not result.get('isError'), payload

    return payload


def wait_tool(client, token, vault_id, check_id, seconds=20.0):
    """
    Read a check over MCP until it stops running.
    """

    import time

    deadline = time.monotonic() + seconds

    while time.monotonic() < deadline:
        check = call(client, token, 'access_check_get', vault_id=vault_id, check_id=check_id)

        if check['status'] != 'running':
            return check

        time.sleep(0.1)

    raise AssertionError('check still running')


@pytest.fixture
def app():
    with practice_app() as running:
        yield running


def test_agent_runs_reads_and_reports(client, vault, app):
    make_account(client, vault['id'], 'Alice', 'alice-token', 'customer')
    bob = make_account(client, vault['id'], 'Bob', 'bob-token', 'customer')
    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    token, _ = issue_token(client, preset='full_access')
    started = call(client, token, 'access_check_run', vault_id=vault['id'], flow_ids=[captured], owner=f'p1')
    check = wait_tool(client, token, vault['id'], started['id'])
    row = check['rows'][0]

    assert row['state'] == 'exposed'
    assert row['cells'][f'p{bob}']['verdict'] == 'same'

    finding = call(client, token, 'access_check_finding', vault_id=vault['id'], check_id=check['id'], row_id=row['id'], account=f'p{bob}')

    assert finding['finding_id']


def test_preview_counts_and_skips(client, vault, app):
    make_account(client, vault['id'], 'Alice', 'alice-token', 'customer')
    kept = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'amount': 10})
    logout = capture(client, vault['id'], app, '/logout', 'alice-token', {'ok': True})

    token, _ = issue_token(client, preset='full_access')
    preview = call(client, token, 'access_check_preview', vault_id=vault['id'], flow_ids=[kept, logout])

    assert preview['requests'] == 1
    assert preview['skipped'].get('sign_out') == 1
