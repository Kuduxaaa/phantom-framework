"""
Governed workflows: definitions are checked (types, references, nodes
that need you present), versioned and restorable; runs execute the
version they started with, log each step, retry, fail part way and
resume without repeating finished steps; dry runs change nothing; an
approval node stops the run for the user; cancelled runs stay
cancelled; a schedule slot or an event starts a run once; agents only
draft, turned off.
"""

import asyncio
import threading
import time

import pytest

from fastapi.testclient import TestClient

from app.core.events import Event
from app.runtime.workflows import on_event, tick
from app.services.workflows.engine import engine
from tests.agent_support import bearer, default_token
from tests.annotations_support import target
from tests.test_mcp import tool, tool_error


DONE = ('succeeded', 'failed', 'cancelled', 'awaiting_approval')


def base() -> str:
    return '/api/v1/workflows'


def wait(client: TestClient, run_id: int) -> dict:
    deadline = time.monotonic() + 20

    while time.monotonic() < deadline:
        run = client.get(f'/api/v1/workflow-runs/{run_id}').json()

        if run['status'] in DONE:
            return run

        time.sleep(0.05)

    raise AssertionError(f'run {run_id} did not finish: {run}')


def finding(client: TestClient, target_id: int, title: str, severity: str) -> dict:
    return client.post('/api/v1/findings', json={'target_id': target_id, 'title': title, 'severity': severity}).json()


def test_definitions_are_checked_versioned_and_restored(client: TestClient, workspace: dict) -> None:
    nodes = client.get('/api/v1/workflows/nodes').json()

    assert {'findings.select', 'scan.start', 'notify'} <= {node['kind'] for node in nodes['nodes']}
    assert next(node for node in nodes['nodes'] if node['kind'] == 'scan.start')['risk'] == 'approval'

    templates = client.get('/api/v1/workflows/templates').json()

    assert all(item['capabilities'] and item['provenance'] and item['requires'] for item in templates)

    checked = client.post('/api/v1/workflows/check', json={'name': 'x', 'triggers': [{'kind': 'schedule', 'every_minutes': 60}], 'steps': [
        {'id': 'a', 'kind': 'findings.select'},
        {'id': 'b', 'kind': 'notify', 'params': {'title': 't'}, 'inputs': {'text': 'a.findings'}},
        {'id': 'c', 'kind': 'findings.summarize', 'inputs': {'findings': 'z.findings'}},
        {'id': 'd', 'kind': 'scan.start', 'params': {'target': 'a.test'}},
        {'id': 'e', 'kind': 'shell.run'},
    ]}).json()['problems']
    messages = {(item['step'], item['field']) for item in checked}

    assert {('b', 'inputs.text'), ('c', 'inputs.findings'), ('d', 'kind'), ('e', 'kind')} <= messages

    created = client.post(base(), json={'name': 'Digest', 'steps': [{'id': 'open', 'kind': 'findings.select'}]}).json()

    assert created['version'] == 1 and created['problems'] == []

    changed = client.patch(f'{base()}/{created["id"]}', json={'steps': [{'id': 'open', 'kind': 'findings.select'}, {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'open.findings'}}]}).json()

    assert changed['version'] == 2
    assert client.patch(f'{base()}/{created["id"]}', json={'name': 'Renamed'}).json()['version'] == 2
    assert [item['version'] for item in client.get(f'{base()}/{created["id"]}/versions').json()] == [2, 1]

    restored = client.post(f'{base()}/{created["id"]}/versions/1/restore').json()

    assert restored['version'] == 3 and len(restored['steps']) == 1

    token = default_token(client)

    assert client.post(base(), json={'name': 'Agent', 'steps': [{'id': 'a', 'kind': 'findings.select'}]}, headers=bearer(token)).status_code == 403

    templated = client.post(f'{base()}/from-template/triage-digest').json()

    assert templated['enabled'] is False and templated['template'] == 'triage-digest' and templated['problems'] == []


def test_a_run_logs_retries_fails_resumes_and_dry_runs(client: TestClient, workspace: dict) -> None:
    engine(client.app.state.container).retry_delay = 0
    target_id = target(client, '127.0.0.1')['id']
    high = finding(client, target_id, 'SQL injection', 'high')
    finding(client, target_id, 'Banner', 'info')

    workflow = client.post(base(), json={'name': 'Triage', 'steps': [
        {'id': 'new', 'kind': 'findings.select', 'params': {'statuses': ['new']}},
        {'id': 'severe', 'kind': 'findings.minimum', 'params': {'minimum': 'high'}, 'inputs': {'findings': 'new.findings'}},
        {'id': 'triage', 'kind': 'findings.set_status', 'params': {'status': 'triaging'}, 'inputs': {'findings': 'severe.findings'}},
        {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'severe.findings'}},
        {'id': 'tell', 'kind': 'notify', 'params': {'title': 'Severe findings'}, 'inputs': {'text': 'count.text'}},
    ]}).json()
    runs = f'{base()}/{workflow["id"]}/runs'

    dry = wait(client, client.post(runs, json={'dry_run': True}).json()['id'])

    assert dry['status'] == 'succeeded' and dry['state']['severe']['outputs'] == {'findings': [high['id']]}
    assert client.get(f'/api/v1/findings/{high["id"]}').json()['status'] == 'new'
    assert [entry['message'] for entry in dry['log'] if entry['step']] == [
        'Select findings: 2 findings',
        'Keep severe ones: 1 finding',
        'Set status: would set 1 finding to triaging',
        'Summarize: 1 finding: 1 high',
        'Notify me: would send "Severe findings: 1 finding: 1 high"',
    ]

    real = wait(client, client.post(runs, json={}).json()['id'])

    assert real['status'] == 'succeeded' and real['state']['count']['outputs']['text'] == '1 finding: 1 high'
    assert client.get(f'/api/v1/findings/{high["id"]}').json()['status'] == 'triaging'
    assert [entry['step'] for entry in real['log'] if entry['step']] == ['new', 'severe', 'triage', 'count', 'tell']
    assert any(item['kind'] == 'workflow' and item['body'] == '1 finding: 1 high' for item in client.get('/api/v1/notifications').json())

    report = client.post(base(), json={'name': 'Report', 'steps': [
        {'id': 'ok', 'kind': 'findings.select', 'params': {'statuses': ['validated']}},
        {'id': 'report', 'kind': 'report.create', 'params': {'title': 'Validated'}, 'inputs': {'findings': 'ok.findings'}, 'retries': 1},
    ]}).json()
    failed = wait(client, client.post(f'{base()}/{report["id"]}/runs', json={}).json()['id'])

    assert failed['status'] == 'failed' and failed['state']['report']['attempts'] == 2 and failed['state']['ok']['status'] == 'succeeded'

    client.patch(f'/api/v1/findings/{high["id"]}', json={'status': 'validated'})
    resumed = client.post(f'/api/v1/workflow-runs/{failed["id"]}/resume').json()

    assert resumed['status'] == 'queued'

    finished = wait(client, failed['id'])

    assert finished['status'] == 'failed' and finished['state']['ok']['attempts'] == 1

    rerun = wait(client, client.post(f'{base()}/{report["id"]}/runs', json={}).json()['id'])

    assert rerun['status'] == 'succeeded' and rerun['state']['report']['outputs']['report']


def test_approval_cancel_and_attended_nodes(client: TestClient, workspace: dict) -> None:
    target(client, '127.0.0.1')
    workflow = client.post(base(), json={'name': 'Scan', 'steps': [
        {'id': 'scan', 'kind': 'scan.start', 'params': {'target': '127.0.0.1'}},
        {'id': 'new', 'kind': 'findings.select'},
    ]}).json()
    runs = f'{base()}/{workflow["id"]}/runs'

    waiting = wait(client, client.post(runs, json={}).json()['id'])

    assert waiting['status'] == 'awaiting_approval' and waiting['state']['scan']['status'] == 'awaiting_approval'
    assert client.get('/api/v1/scans').json() == [] or all(scan.get('triggered_by') != 'workflow' for scan in client.get('/api/v1/scans').json())

    scans_before = len(client.get('/api/v1/scans').json())

    client.post(f'/api/v1/workflow-runs/{waiting["id"]}/approve')
    approved = wait(client, waiting['id'])

    assert approved['status'] == 'succeeded' and approved['state']['scan']['outputs']['scan']
    assert len(client.get('/api/v1/scans').json()) == scans_before + 1

    second = wait(client, client.post(runs, json={}).json()['id'])
    cancelled = client.post(f'/api/v1/workflow-runs/{second["id"]}/cancel').json()

    assert cancelled['status'] == 'cancelled'
    assert client.post(f'/api/v1/workflow-runs/{second["id"]}/approve').status_code == 409

    async def by_schedule() -> int:
        run, _ = await engine(client.app.state.container).start(workflow['id'], 'schedule', 'k')

        return run.id

    refused = wait(client, client.portal.call(by_schedule))

    assert refused['status'] == 'failed' and refused['state']['scan']['error'] == 'needs you present'

    client.patch(f'{base()}/{workflow["id"]}', json={'enabled': False})

    assert client.post(runs, json={}).status_code == 409
    dry = client.post(runs, json={'dry_run': True})

    assert dry.status_code == 202 and wait(client, dry.json()['id'])['status'] == 'succeeded'


def test_schedules_and_events_start_a_run_once(client: TestClient, workspace: dict) -> None:
    container = client.app.state.container
    workflow = client.post(base(), json={'name': 'Both', 'triggers': [{'kind': 'schedule', 'every_minutes': 60}, {'kind': 'event', 'event': 'scan.completed'}], 'steps': [
        {'id': 'all', 'kind': 'findings.select'},
    ]}).json()

    async def fire() -> None:
        await tick(container)
        await tick(container)
        event = Event(type='scan.updated', data={'id': 41, 'status': 'completed'})
        await on_event(container, event)
        await on_event(container, event)
        await on_event(container, Event(type='scan.updated', data={'id': 41, 'status': 'completed'}))
        await asyncio.gather(*engine(container).tasks.values(), return_exceptions=True)

    client.portal.call(fire)

    runs = client.get(f'{base()}/{workflow["id"]}/runs').json()

    assert sorted(run['trigger'] for run in runs) == ['event', 'schedule']
    assert all(run['status'] == 'succeeded' for run in runs)


def test_an_agent_only_drafts(client: TestClient, workspace: dict) -> None:
    options = tool(client, 'workflow_options')

    assert {'findings.select', 'notify'} <= {step['kind'] for step in options['steps']}
    assert not any(step['kind'].startswith('program.') for step in options['steps'])

    steps = [
        {'id': 'new', 'kind': 'findings.select', 'params': {'statuses': ['new']}},
        {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'new.findings'}},
        {'id': 'tell', 'kind': 'notify', 'params': {'title': 'New findings'}, 'inputs': {'text': 'count.text'}},
    ]
    broken = tool_error(client, 'workflow_create', name='Broken', steps=[{'id': 'a', 'kind': 'shell.run'}])

    assert broken['code'] == 'invalid_value' and broken['details']['problems'][0]['step'] == 'a'
    assert client.get(base()).json() == []

    made = tool(client, 'workflow_create', name='Digest', steps=steps, triggers=[{'kind': 'schedule', 'every_minutes': 1440}])

    assert made['enabled'] is False and made['draft'] is True and made['problems'] == []

    redone = tool(client, 'workflow_update', workflow_id=made['id'], name='Weekly digest', steps=steps, triggers=[{'kind': 'schedule', 'every_minutes': 10080}])

    assert redone['version'] == 2 and redone['name'] == 'Weekly digest' and redone['enabled'] is False

    path = f'{base()}/{made["id"]}'

    assert client.patch(path, json={'enabled': True}).json()['enabled'] is True
    assert client.patch(path, json={'enabled': False}).json()['template'] is None

    refused = tool_error(client, 'workflow_update', workflow_id=made['id'], name='Mine now', steps=steps)

    assert refused['code'] == 'permission_denied'
    assert client.get(path).json()['name'] == 'Weekly digest'
    assert [row['draft'] for row in tool(client, 'workflow_list')['workflows']] == [False]


def test_a_run_resumed_while_its_step_still_finishes_repeats_nothing(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Cancelling lets the step in progress finish; a resume meanwhile
    continues after it instead of beside it.
    """

    begun, release, executed = threading.Event(), threading.Event(), []

    async def slow(kind, context, params, inputs):
        executed.append(context.step_id)
        begun.set()

        while len(executed) == 1 and not release.is_set():
            await asyncio.sleep(0.01)

        return {'text': 'x', 'findings': []}

    monkeypatch.setattr('app.services.workflows.engine.execute', slow)

    workflow = client.post(base(), json={'name': 'Digest', 'steps': [
        {'id': 'new', 'kind': 'findings.select'},
        {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'new.findings'}},
        {'id': 'tell', 'kind': 'notify', 'params': {'title': 'Done'}, 'inputs': {'text': 'count.text'}},
    ]}).json()
    run_id = client.post(f'{base()}/{workflow["id"]}/runs', json={}).json()['id']

    assert begun.wait(10)
    assert client.post(f'/api/v1/workflow-runs/{run_id}/cancel').json()['status'] == 'cancelled'
    assert client.post(f'/api/v1/workflow-runs/{run_id}/resume').json()['status'] == 'queued'

    release.set()
    run = wait(client, run_id)

    assert run['status'] == 'succeeded'
    assert executed == ['new', 'count', 'tell']
