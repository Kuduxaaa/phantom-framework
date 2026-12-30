"""
Operation-plan MCP tools: an agent commits a graph and reads its ready
frontier, advances objectives and records facts to unblock dependents,
and is refused a malformed graph or a change built on a stale revision —
the same use cases the REST endpoints serve.
"""

from fastapi.testclient import TestClient

from tests.test_mcp import tool, tool_error


def test_an_agent_commits_and_advances_a_plan(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[
        {'key': 'recon', 'title': 'Map the target'},
        {'key': 'exploit', 'title': 'Exploit a weakness', 'prereqs': {'blocked_by': ['recon']}, 'produces_fact_ids': ['shell']},
        {'key': 'loot', 'title': 'Collect loot', 'prereqs': {'required_fact_ids': ['shell']}},
    ], goal='Prove remote code execution')

    plan_id = plan['id']

    assert plan['revision'] == 1
    assert plan['ready'] == ['recon']

    tool(client, 'plan_advance', plan_id=plan_id, objective='recon', status='active', expected_revision=1)
    advanced = tool(client, 'plan_advance', plan_id=plan_id, objective='recon', status='completed', outcome='no-finding', expected_revision=2)

    assert advanced['ready'] == ['exploit']

    tool(client, 'plan_advance', plan_id=plan_id, objective='exploit', status='active', expected_revision=3)
    tool(client, 'plan_advance', plan_id=plan_id, objective='exploit', status='completed', outcome='finding', evidence_path='/workspace/shell.json', expected_revision=4)

    recorded = tool(client, 'plan_record_fact', plan_id=plan_id, fact='shell', producer='exploit', evidence_path='/workspace/shell.json', expected_revision=5)
    assert recorded['ready'] == ['loot']

    revoked = tool(client, 'plan_revoke_fact', plan_id=plan_id, fact='shell', reason='shell lost', expected_revision=6)
    assert 'loot' not in revoked['ready']

    assert tool(client, 'plan_get', plan_id=plan_id)['id'] == plan_id
    assert any(item['id'] == plan_id for item in tool(client, 'plan_list'))


def test_an_agent_reads_the_frontier_and_dispatches(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[
        {'key': 'recon', 'title': 'Recon', 'priority': 1},
        {'key': 'scan', 'title': 'Scan', 'priority': 5},
    ])
    plan_id = plan['id']

    frontier = tool(client, 'plan_frontier', plan_id=plan_id)
    assert [brief['objective'] for brief in frontier['ready']] == ['scan', 'recon']

    dispatched = tool(client, 'plan_dispatch', plan_id=plan_id, expected_revision=1)
    assert dispatched['brief']['objective'] == 'scan'
    assert next(o for o in dispatched['plan']['objectives'] if o['key'] == 'scan')['status'] == 'active'


def test_an_agent_reads_the_attack_path(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[
        {'key': 'sqli', 'title': 'SQLi', 'produces_fact_ids': ['creds']},
        {'key': 'idor', 'title': 'IDOR', 'prereqs': {'required_fact_ids': ['creds']}},
    ])
    pid = plan['id']

    tool(client, 'plan_advance', plan_id=pid, objective='sqli', status='active', expected_revision=1)
    tool(client, 'plan_advance', plan_id=pid, objective='sqli', status='completed', outcome='finding', evidence_path='/workspace/sqli.json', expected_revision=2)
    tool(client, 'plan_record_fact', plan_id=pid, fact='creds', producer='sqli', evidence_path='/workspace/creds.json', expected_revision=3)
    tool(client, 'plan_advance', plan_id=pid, objective='idor', status='active', expected_revision=4)
    tool(client, 'plan_advance', plan_id=pid, objective='idor', status='completed', outcome='finding', evidence_path='/workspace/idor.json', expected_revision=5)

    paths = tool(client, 'plan_attack_paths', plan_id=pid)
    assert [link['objective'] for link in paths['paths'][0]['links']] == ['sqli', 'idor']
    assert 'reach' in paths  # the deepest path's kill-chain reach travels with the tool result


def test_an_agent_reads_parallel_capacity(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[
        {'key': 'a', 'title': 'A', 'priority': 2},
        {'key': 'b', 'title': 'B', 'priority': 1},
    ])

    cap = tool(client, 'plan_capacity', plan_id=plan['id'], max_active=2, request_budget=80)
    assert cap['dispatchable'] == ['a', 'b']
    assert cap['per_objective_requests'] == 40


def test_an_agent_reads_the_finish_gate(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[{'key': 'a', 'title': 'A'}])

    assert tool(client, 'plan_progress', plan_id=plan['id'])['state'] == 'ready'

    tool(client, 'plan_advance', plan_id=plan['id'], objective='a', status='active', expected_revision=1)
    tool(client, 'plan_advance', plan_id=plan['id'], objective='a', status='completed', outcome='objective-met', evidence_path='/workspace/a.json', expected_revision=2)

    gate = tool(client, 'plan_progress', plan_id=plan['id'])
    assert gate['state'] == 'won' and gate['done']


def test_an_agent_starts_from_a_playbook(client: TestClient, workspace: dict) -> None:
    books = {book['id'] for book in tool(client, 'plan_playbooks')}
    assert {'web-app', 'api', 'external-network'} <= books

    plan = tool(client, 'plan_from_playbook', playbook='api', goal='Assess the API')
    assert plan['goal'] == 'Assess the API'
    assert plan['ready'] == ['enumerate']


def test_an_agent_reads_kill_chain_coverage(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[
        {'key': 'recon', 'title': 'Recon', 'phase': 'recon'},
        {'key': 'pivot', 'title': 'Pivot', 'phase': 'lateral movement'},
    ])

    cov = tool(client, 'plan_coverage', plan_id=plan['id'])
    tactics = {t['tactic']: t for t in cov['tactics']}
    assert tactics['reconnaissance']['status'] == 'planned'
    assert tactics['lateral-movement']['status'] == 'planned'
    assert tactics['exfiltration']['status'] == 'absent'


def test_a_malformed_graph_is_refused(client: TestClient, workspace: dict) -> None:
    error = tool_error(client, 'plan_commit', objectives=[
        {'key': 'a', 'title': 'A', 'prereqs': {'blocked_by': ['ghost']}},
    ])

    assert error['code'] == 'invalid_value'


def test_a_stale_revision_is_refused(client: TestClient, workspace: dict) -> None:
    plan = tool(client, 'plan_commit', objectives=[{'key': 'recon', 'title': 'Recon'}])

    tool(client, 'plan_advance', plan_id=plan['id'], objective='recon', status='active', expected_revision=1)

    error = tool_error(client, 'plan_advance', plan_id=plan['id'], objective='recon', status='completed', outcome='no-finding', expected_revision=1)

    assert error['code'] == 'conflict'
