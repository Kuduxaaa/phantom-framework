"""
Operation-plan endpoints: a plan is committed and read back with its ready
frontier, objectives and facts are advanced through the API, a malformed
graph is refused, a change built on a stale revision is a conflict, and a
missing plan is a 404.
"""

from fastapi.testclient import TestClient


BASE = '/api/v1/operation-plans'


def test_commit_read_and_advance_a_plan(client: TestClient, workspace: dict) -> None:
    created = client.post(BASE, json={'objectives': [
        {'key': 'recon', 'title': 'Map the target'},
        {'key': 'exploit', 'title': 'Exploit a weakness', 'prereqs': {'blocked_by': ['recon']}, 'produces_fact_ids': ['shell']},
        {'key': 'loot', 'title': 'Collect loot', 'prereqs': {'required_fact_ids': ['shell']}},
    ]})

    assert created.status_code == 201, created.text

    plan = created.json()
    plan_id = plan['id']

    assert plan['revision'] == 1
    assert plan['ready'] == ['recon']
    assert {objective['key'] for objective in plan['objectives']} == {'recon', 'exploit', 'loot'}

    # Dispatch and complete recon; exploit becomes ready.
    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'active', 'expected_revision': 1}).raise_for_status()
    done = client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'completed', 'outcome': 'no-finding', 'expected_revision': 2})

    assert done.status_code == 200
    assert done.json()['ready'] == ['exploit']

    # Complete exploit and record the fact it produces; loot becomes ready.
    client.put(f'{BASE}/{plan_id}/objectives/exploit', json={'status': 'active', 'expected_revision': 3}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/exploit', json={'status': 'completed', 'outcome': 'finding', 'evidence_path': '/workspace/shell.json', 'expected_revision': 4}).raise_for_status()

    recorded = client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': 'shell', 'producer_key': 'exploit', 'evidence_path': '/workspace/shell.json', 'expected_revision': 5})

    assert recorded.status_code == 201
    assert recorded.json()['ready'] == ['loot']

    # Revoke the fact; loot is gated again.
    revoked = client.post(f'{BASE}/{plan_id}/facts/shell/revoke', json={'reason': 'shell lost', 'expected_revision': 6})

    assert revoked.status_code == 200
    assert 'loot' not in revoked.json()['ready']

    assert client.get(f'{BASE}/{plan_id}').json()['id'] == plan_id
    assert any(item['id'] == plan_id for item in client.get(BASE).json())


def test_frontier_and_dispatch(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'recon', 'title': 'Map the target', 'priority': 1, 'produces_fact_ids': ['hosts']},
        {'key': 'scan', 'title': 'Scan services', 'priority': 5},
        {'key': 'exploit', 'title': 'Exploit', 'prereqs': {'required_fact_ids': ['hosts']}},
    ]}).json()['id']

    # The frontier is ready objectives in priority order, each with a brief;
    # exploit is gated by the fact and absent.
    frontier = client.get(f'{BASE}/{plan_id}/frontier').json()
    assert [brief['objective'] for brief in frontier['ready']] == ['scan', 'recon']
    assert client.get(f'{BASE}/{plan_id}/frontier').json()['ready'][1]['produces'] == ['hosts']

    # Dispatch marks the highest-priority ready objective active and returns its brief.
    dispatched = client.post(f'{BASE}/{plan_id}/dispatch', json={'expected_revision': 1})
    assert dispatched.status_code == 200

    body = dispatched.json()
    assert body['brief']['objective'] == 'scan'
    assert next(o for o in body['plan']['objectives'] if o['key'] == 'scan')['status'] == 'active'

    # Once recon completes and its fact is recorded, exploit's brief carries the input.
    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'active', 'expected_revision': 2}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'completed', 'outcome': 'no-finding', 'expected_revision': 3}).raise_for_status()
    client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': 'hosts', 'producer_key': 'recon', 'evidence_path': '/workspace/hosts.json', 'expected_revision': 4}).raise_for_status()

    ready = {brief['objective']: brief for brief in client.get(f'{BASE}/{plan_id}/frontier').json()['ready']}
    assert ready['exploit']['inputs'] == {'hosts': '/workspace/hosts.json'}


def test_dispatch_with_nothing_ready_is_a_409(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'a', 'title': 'A'},
        {'key': 'b', 'title': 'B', 'prereqs': {'blocked_by': ['a']}},
    ]}).json()['id']

    # Dispatch 'a' (the only ready one); then nothing is ready until it completes.
    client.post(f'{BASE}/{plan_id}/dispatch', json={'expected_revision': 1}).raise_for_status()

    assert client.post(f'{BASE}/{plan_id}/dispatch', json={'expected_revision': 2}).status_code == 409


def test_attack_paths_compose_the_chain(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'sqli', 'title': 'SQL injection', 'produces_fact_ids': ['creds']},
        {'key': 'idor', 'title': 'Authenticated IDOR', 'prereqs': {'required_fact_ids': ['creds']}},
    ]}).json()['id']

    # Prove both links and carry the fact between them.
    client.put(f'{BASE}/{plan_id}/objectives/sqli', json={'status': 'active', 'expected_revision': 1}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/sqli', json={'status': 'completed', 'outcome': 'finding', 'severity': 'medium', 'evidence_path': '/workspace/sqli.json', 'expected_revision': 2}).raise_for_status()
    client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': 'creds', 'producer_key': 'sqli', 'evidence_path': '/workspace/creds.json', 'expected_revision': 3}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/idor', json={'status': 'active', 'expected_revision': 4}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/idor', json={'status': 'completed', 'outcome': 'finding', 'severity': 'high', 'evidence_path': '/workspace/idor.json', 'expected_revision': 5}).raise_for_status()

    paths = client.get(f'{BASE}/{plan_id}/attack-paths')
    assert paths.status_code == 200

    body = paths.json()
    assert len(body['paths']) == 1

    chain = body['paths'][0]
    assert chain['terminal'] == 'idor'
    assert [link['objective'] for link in chain['links']] == ['sqli', 'idor']
    assert chain['links'][1]['via_facts'] == ['creds']
    assert chain['links'][1]['severity'] == 'high'
    assert chain['severity'] == 'high'  # worst link; only two tactics, so no cross-tactic bump
    # These two links name no tactic, so the deepest reach is empty, not complete.
    assert body['reach']['complete'] is False and body['reach']['span'] == 0


def test_attack_paths_report_a_complete_kill_chain_reach(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'foothold', 'title': 'Foothold', 'phase': 'initial-access', 'produces_fact_ids': ['shell']},
        {'key': 'exec', 'title': 'Run code', 'phase': 'execution', 'prereqs': {'required_fact_ids': ['shell']}, 'produces_fact_ids': ['root']},
        {'key': 'impact', 'title': 'Encrypt the data', 'phase': 'impact', 'prereqs': {'required_fact_ids': ['root']}},
    ]}).json()['id']

    steps = [
        ('foothold', 'shell', '/workspace/foothold.json'),
        ('exec', 'root', '/workspace/exec.json'),
        ('impact', None, '/workspace/impact.json'),
    ]
    rev = 1
    for key, fact, evidence in steps:
        client.put(f'{BASE}/{plan_id}/objectives/{key}', json={'status': 'active', 'expected_revision': rev}).raise_for_status(); rev += 1
        client.put(f'{BASE}/{plan_id}/objectives/{key}', json={'status': 'completed', 'outcome': 'finding', 'severity': 'high', 'evidence_path': evidence, 'expected_revision': rev}).raise_for_status(); rev += 1
        if fact:
            client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': fact, 'producer_key': key, 'evidence_path': f'/workspace/{fact}.json', 'expected_revision': rev}).raise_for_status(); rev += 1

    reach = client.get(f'{BASE}/{plan_id}/attack-paths').json()['reach']
    assert reach['complete'] is True  # entry through to impact — a demonstrated end-to-end attack
    assert reach['from_entry'] and reach['reaches_impact']
    assert reach['first'] == 'Initial access' and reach['last'] == 'Impact'
    assert reach['tactics'] == ['Initial access', 'Execution', 'Impact']


def test_progress_is_the_finish_gate(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'a', 'title': 'A'},
        {'key': 'b', 'title': 'B', 'prereqs': {'blocked_by': ['a']}},
    ]}).json()['id']

    fresh = client.get(f'{BASE}/{plan_id}/progress')
    assert fresh.status_code == 200
    assert fresh.json()['state'] == 'ready'
    assert fresh.json()['ready'] == ['a']
    assert {b['objective'] for b in fresh.json()['blockers']} == {'b'}

    client.put(f'{BASE}/{plan_id}/objectives/a', json={'status': 'active', 'expected_revision': 1}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/a', json={'status': 'completed', 'outcome': 'finding', 'severity': 'high', 'evidence_path': '/workspace/a.json', 'expected_revision': 2}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/b', json={'status': 'active', 'expected_revision': 3}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/b', json={'status': 'completed', 'outcome': 'no-finding', 'expected_revision': 4}).raise_for_status()

    done = client.get(f'{BASE}/{plan_id}/progress').json()
    assert done['state'] == 'won'
    assert done['done'] and done['won'] and done['proven'] == 1
    assert done['severity'] == 'high'  # a's finding was recorded high


def test_exit_gate_end_to_end(client: TestClient, workspace: dict) -> None:
    # The M11 exit gate through the public API: commit a chained plan, prove each
    # link carrying the won state to the next, and read the composed attack path.
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'recon', 'title': 'Map the surface', 'phase': 'reconnaissance', 'produces_fact_ids': ['surface']},
        {'key': 'foothold', 'title': 'Get a foothold', 'phase': 'initial-access', 'prereqs': {'required_fact_ids': ['surface']}, 'produces_fact_ids': ['creds']},
        {'key': 'lateral', 'title': 'Move laterally', 'phase': 'lateral-movement', 'prereqs': {'required_fact_ids': ['creds']}},
    ]}).json()['id']

    # The dispatcher's view: only recon is ready; it alone fits a free slot.
    cap = client.get(f'{BASE}/{plan_id}/capacity', params={'max_active': 3}).json()
    assert cap['dispatchable'] == ['recon']

    # recon: dispatch it through the seam, then prove it and record the surface fact.
    assert client.post(f'{BASE}/{plan_id}/dispatch', json={'expected_revision': 1}).json()['brief']['objective'] == 'recon'
    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'completed', 'outcome': 'finding', 'severity': 'low', 'evidence_path': '/workspace/recon.json', 'expected_revision': 2}).raise_for_status()
    client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': 'surface', 'producer_key': 'recon', 'evidence_path': '/workspace/surface.json', 'expected_revision': 3}).raise_for_status()

    # foothold is now ready; prove it and carry creds forward.
    client.put(f'{BASE}/{plan_id}/objectives/foothold', json={'status': 'active', 'expected_revision': 4}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/foothold', json={'status': 'completed', 'outcome': 'finding', 'severity': 'high', 'evidence_path': '/workspace/foothold.json', 'expected_revision': 5}).raise_for_status()
    client.post(f'{BASE}/{plan_id}/facts', json={'fact_key': 'creds', 'producer_key': 'foothold', 'evidence_path': '/workspace/creds.json', 'expected_revision': 6}).raise_for_status()

    # lateral is unblocked by the carried creds.
    client.put(f'{BASE}/{plan_id}/objectives/lateral', json={'status': 'active', 'expected_revision': 7}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/lateral', json={'status': 'completed', 'outcome': 'finding', 'severity': 'high', 'evidence_path': '/workspace/lateral.json', 'expected_revision': 8}).raise_for_status()

    progress = client.get(f'{BASE}/{plan_id}/progress').json()
    assert progress['state'] == 'won' and progress['proven'] == 3

    chain = client.get(f'{BASE}/{plan_id}/attack-paths').json()['paths'][0]
    assert [link['objective'] for link in chain['links']] == ['recon', 'foothold', 'lateral']
    assert chain['links'][1]['via_facts'] == ['surface']
    assert chain['links'][2]['via_facts'] == ['creds']
    # Three tactics crossed: the worst link (high) is raised one level.
    assert chain['severity'] == 'critical'
    assert progress['severity'] == 'critical'


def test_capacity_is_the_parallel_budget(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'a', 'title': 'A', 'priority': 5},
        {'key': 'b', 'title': 'B', 'priority': 3},
        {'key': 'c', 'title': 'C', 'priority': 1},
    ]}).json()['id']

    body = client.get(f'{BASE}/{plan_id}/capacity', params={'max_active': 2, 'request_budget': 100})
    assert body.status_code == 200

    cap = body.json()
    assert cap['slots'] == 2
    assert cap['dispatchable'] == ['a', 'b']  # priority order, capped at free slots
    assert cap['lanes'] == 2
    assert cap['per_objective_requests'] == 50  # 100 shared across 2 lanes


def test_playbooks_are_listed(client: TestClient, workspace: dict) -> None:
    body = client.get(f'{BASE}/playbooks')
    assert body.status_code == 200

    books = {book['id']: book for book in body.json()}
    assert {'web-app', 'api', 'external-network'} <= set(books)
    assert books['web-app']['objective_count'] >= 3
    assert 'reconnaissance' in books['web-app']['phases']


def test_a_plan_is_committed_from_a_playbook(client: TestClient, workspace: dict) -> None:
    created = client.post(f'{BASE}/from-playbook', json={'playbook': 'web-app', 'goal': 'Assess the shop'})
    assert created.status_code == 201

    plan = created.json()
    assert plan['goal'] == 'Assess the shop'
    assert len(plan['objectives']) >= 3
    # Mapping is the only objective with no prerequisites, so it is the frontier.
    assert plan['ready'] == ['map']


def test_an_unknown_playbook_is_a_404(client: TestClient, workspace: dict) -> None:
    assert client.post(f'{BASE}/from-playbook', json={'playbook': 'nope'}).status_code == 404


def test_a_plan_is_committed_from_static_sinks(client: TestClient, workspace: dict) -> None:
    created = client.post(f'{BASE}/from-sinks', json={'goal': 'Confirm the SAST hits', 'sinks': [
        {'title': 'SQL injection in source code', 'cwe': 'CWE-89', 'file': 'app/views/orders.py', 'line': 42,
         'affected_url': 'https://shop.test/orders', 'affected_parameter': 'id', 'severity': 'high'},
        # No endpoint: skipped, not committed.
        {'title': 'Command injection in source code', 'cwe': 'CWE-78', 'file': 'app/jobs/run.py', 'line': 9, 'severity': 'high'},
    ]})
    assert created.status_code == 201

    plan = created.json()
    assert plan['goal'] == 'Confirm the SAST hits'
    # Only the routed sink became an objective; it is ready at once and produces the code-line fact.
    assert len(plan['objectives']) == 1
    objective = plan['objectives'][0]
    assert objective['phase'] == 'execution'
    assert objective['produces_fact_ids'] == ['sink:app/views/orders.py:42']
    assert plan['ready'] == [objective['key']]


def test_sinks_with_no_endpoint_are_refused(client: TestClient, workspace: dict) -> None:
    # Nothing to confirm against → 422, no empty plan committed.
    refused = client.post(f'{BASE}/from-sinks', json={'sinks': [
        {'title': 'Command injection', 'cwe': 'CWE-78', 'file': 'app/jobs/run.py', 'line': 9},
    ]})
    assert refused.status_code == 422


def test_from_findings_needs_a_target_or_scan(client: TestClient, workspace: dict) -> None:
    # The route is wired, and reading every finding in the workspace is refused:
    # name a target or a scan → 422 without one.
    assert client.post(f'{BASE}/from-findings', json={'goal': 'Confirm stored hits'}).status_code == 422


def test_kill_chain_coverage(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'recon', 'title': 'Recon', 'phase': 'reconnaissance'},
        {'key': 'foothold', 'title': 'Get in', 'phase': 'initial-access'},
        {'key': 'misc', 'title': 'Misc', 'phase': 'whatever'},
    ]}).json()['id']

    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'active', 'expected_revision': 1}).raise_for_status()
    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'completed', 'outcome': 'finding', 'evidence_path': '/workspace/r.json', 'expected_revision': 2}).raise_for_status()

    body = client.get(f'{BASE}/{plan_id}/coverage')
    assert body.status_code == 200

    data = body.json()
    tactics = {t['tactic']: t for t in data['tactics']}
    assert len(data['tactics']) == 14
    assert tactics['reconnaissance']['status'] == 'proven'
    assert tactics['initial-access']['status'] == 'planned'
    assert tactics['lateral-movement']['status'] == 'absent'
    assert data['untagged']['objectives'] == ['misc']


def test_a_malformed_graph_is_a_422(client: TestClient, workspace: dict) -> None:
    response = client.post(BASE, json={'objectives': [
        {'key': 'a', 'title': 'A', 'prereqs': {'blocked_by': ['ghost']}},
    ]})

    assert response.status_code == 422


def test_a_stale_revision_is_a_409(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [{'key': 'recon', 'title': 'Recon'}]}).json()['id']

    client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'active', 'expected_revision': 1}).raise_for_status()

    stale = client.put(f'{BASE}/{plan_id}/objectives/recon', json={'status': 'completed', 'outcome': 'no-finding', 'expected_revision': 1})

    assert stale.status_code == 409


def test_dispatching_before_ready_is_a_409(client: TestClient, workspace: dict) -> None:
    plan_id = client.post(BASE, json={'objectives': [
        {'key': 'recon', 'title': 'Recon'},
        {'key': 'exploit', 'title': 'Exploit', 'prereqs': {'blocked_by': ['recon']}},
    ]}).json()['id']

    response = client.put(f'{BASE}/{plan_id}/objectives/exploit', json={'status': 'active', 'expected_revision': 1})

    assert response.status_code == 409


def test_a_missing_plan_is_a_404(client: TestClient, workspace: dict) -> None:
    assert client.get(f'{BASE}/999999').status_code == 404
