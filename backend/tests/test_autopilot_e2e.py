"""
Autopilot end to end (`docs/roadmap/m10-code-and-autonomy.md`, AUTOPILOT
exit gate): give it a goal and a target, and an unattended run maps the
site, finds a weakness, proves it with a request, verifies it apart from
the model's own say-so, and writes a report with the proof and nothing
more — without ever leaving its scope.

The site is the same small shop `test_scan_research.py` uses: invoices
are shown to anybody who asks, an IDOR a scripted model reasons about,
tests for real against the lab server, and proves with a control request
the research stage checks again on its own.
"""

from typing import Any, Dict, Iterator, List

import pytest

from aiohttp import web
from fastapi.testclient import TestClient

from app.agents.providers.types import DoneEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from tests.provider_support import ScriptedAdapter, create_provider, set_grants, wait_for
from tests.scan_lab import Lab, serving


MODEL = '/api/v1/scan-research-model'

RUNS = '/api/v1/autopilot-runs'

KINDS = {'look': 'Now: look at', 'test': 'Now: settle', 'check': 'Now: check'}

TERMINAL = {'completed', 'failed', 'stopped'}


def shop(lab: Lab, request: web.Request) -> web.Response:
    """
    A shop that shows any invoice to anybody, but for a locked one.
    """

    lab.requests.append(f'{request.method} {request.path_qs}')

    if request.path == '/invoices':
        number = request.query.get('id', '')

        if number == '3':
            return web.Response(status=403, text='This invoice is locked')

        return web.Response(text=f'Invoice {number} of customer-{number}') if number in ('1', '2') else web.Response(status=404, text='No such invoice')

    return web.Response(text='<a href="/invoices?id=1">Invoice</a>', content_type='text/html')


@pytest.fixture
def lab() -> Iterator[Lab]:
    with serving(Lab(mode='shop'), shop) as running:
        yield running


def say(text: str = 'Done') -> List[Any]:
    return [TextDelta(text), UsageEvent(10, 5), DoneEvent()]


def call(name: str, **arguments: Any) -> List[Any]:
    return [ToolCallEvent(ToolCall(f'call-{name}', name, arguments)), UsageEvent(10, 5), DoneEvent()]


def idea(statement: str = 'Invoices are shown to anybody') -> List[Any]:
    return call(
        'hypothesis_add',
        statement=statement, because='The address carries a plain number.',
        confirm_if='Invoice 2 is shown.', refute_if='It is refused.', severity='high', priority=2,
    )


class Mind(ScriptedAdapter):
    """
    A model that answers by the kind of turn it is in, the same seam
    `test_scan_research.py` uses so nothing here reaches a real model.
    """

    def __init__(self, scripts: Dict[str, List[Any]]):
        super().__init__([])

        self.scripts = {kind: list(rounds) for kind, rounds in scripts.items()}
        self.seen: Dict[str, List[Any]] = {}

    async def events(self, request: Any):
        kind = next(kind for kind, text in KINDS.items() if text in request.system)
        self.seen.setdefault(kind, []).append(request)
        rounds = self.scripts.get(kind, [])

        for item in (rounds.pop(0) if rounds else say()):
            yield item


def wait(client: TestClient, run_id: int, timeout: float = 120) -> dict:
    def look() -> Any:
        run = client.get(f'{RUNS}/{run_id}').json()

        return run if run['status'] in TERMINAL else None

    return wait_for(look, timeout=timeout)


def test_autopilot_proves_a_finding_and_writes_a_report(client: TestClient, lab: Lab) -> None:
    """
    One run of the shop: it maps the page, is told the goal once research
    starts, tests the invoice address for real, proves the IDOR with a
    control request, and ends with exactly that one proven finding in a
    written report; nothing tentative is left unexplained.
    """

    defaulted = client.put('/api/v1/scan-defaults', json={
        'engines': ['crawler'], 'crawl': {'depth': 1, 'max_pages': 5}, 'access': {'enabled': False}, 'http': {'timeout': 5},
    })

    assert defaulted.status_code == 200, defaulted.text

    provider = create_provider(client)
    set_grants(client, provider['id'], preset='full_access')
    mind = Mind({
        'look':  [idea()],
        'check': [call('check_verdict', verdict='confirmed', reason='A stranger reads a customer name.')] * 2,
    })
    client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: mind

    assert client.put(MODEL, json={'provider_id': provider['id'], 'confirm_sharing': True}).json()['ready'] is True

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()['id']
    mind.scripts['test'] = [
        call('test_send', method='GET', url=f'{lab.url}/invoices?id=2', why='See whether invoice 2 is shown'),
        call(
            'hypothesis_verdict', verdict='confirmed', reason='Invoice 2 came back without signing in.', impact='Anybody reads every invoice.',
            proof={
                'request': {'method': 'GET', 'url': f'{lab.url}/invoices?id=2'},
                'expect':  [{'type': 'status', 'status': [200]}, {'type': 'word', 'words': ['customer-2']}],
                'control': {'method': 'GET', 'url': f'{lab.url}/invoices?id=3'},
            },
        ),
    ]

    client.app.state.container.autopilot.poll_interval = 0.05
    started = client.post(RUNS, json={'target_id': target, 'url': f'{lab.url}/', 'goal': 'Look for IDOR in the invoices'})

    assert started.status_code == 202, started.text
    run_id = started.json()['id']

    run = wait(client, run_id)

    assert run['status'] == 'completed', run.get('error')
    assert run['stage'] == 'done'
    assert run['summary'] == {'findings_total': 1, 'findings_proven': 1, 'findings_tentative': 0, 'checks_skipped': []}
    assert any(entry['message'].startswith('Told the research:') for entry in run['timeline'])
    assert run['goal_applied'] is True
    assert any(entry['message'] == 'Wrote report #%d' % run['report_id'] for entry in run['timeline'])

    [finding] = client.get('/api/v1/findings', params={'scan_id': run['scan_id']}).json()

    assert finding['title'] == 'Invoices are shown to anybody' and finding['confidence'] == 'firm'

    report = client.get(f'/api/v1/reports/{run["report_id"]}').json()

    assert report['title'] == 'Autopilot assessment of 127.0.0.1'
    assert any(section['finding_id'] == finding['id'] for section in report['sections'])

    limitations = next(section for section in report['sections'] if section['kind'] == 'limitations')

    assert 'proved 1 finding(s), included above' in limitations['body']
    assert all(line.startswith(('GET /', 'GET /invoices')) for line in lab.requests), 'every request stayed on the shop'


def test_autopilot_overrules_a_refuted_lead_and_reports_nothing(client: TestClient, lab: Lab) -> None:
    """
    False-positive resistance: a lead the test alone made look confirmed
    is overruled by the independent check stage research always runs
    before trusting a result, so it never becomes a finding — proof, not
    one model's say-so, is what reaches a report.
    """

    defaulted = client.put('/api/v1/scan-defaults', json={
        'engines': ['crawler'], 'crawl': {'depth': 1, 'max_pages': 5}, 'access': {'enabled': False}, 'http': {'timeout': 5},
    })

    assert defaulted.status_code == 200, defaulted.text

    provider = create_provider(client)
    set_grants(client, provider['id'], preset='full_access')
    mind = Mind({
        'look':  [idea()],
        'check': [call('check_verdict', verdict='refuted', reason='These are public samples, not customer data.')],
    })
    client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: mind

    assert client.put(MODEL, json={'provider_id': provider['id'], 'confirm_sharing': True}).json()['ready'] is True

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()['id']
    mind.scripts['test'] = [
        call('test_send', method='GET', url=f'{lab.url}/invoices?id=2', why='See whether invoice 2 is shown'),
        call(
            'hypothesis_verdict', verdict='confirmed', reason='Invoice 2 came back without signing in.', impact='Anybody reads every invoice.',
            proof={
                'request': {'method': 'GET', 'url': f'{lab.url}/invoices?id=2'},
                'expect':  [{'type': 'status', 'status': [200]}, {'type': 'word', 'words': ['customer-2']}],
                'control': {'method': 'GET', 'url': f'{lab.url}/invoices?id=9'},
            },
        ),
    ]

    client.app.state.container.autopilot.poll_interval = 0.05
    started = client.post(RUNS, json={'target_id': target, 'url': f'{lab.url}/', 'goal': 'Look for IDOR in the invoices'})

    assert started.status_code == 202, started.text
    run_id = started.json()['id']

    run = wait(client, run_id)

    assert run['status'] == 'completed', run.get('error')
    assert run['summary'] == {'findings_total': 0, 'findings_proven': 0, 'findings_tentative': 0, 'checks_skipped': []}
    assert client.get('/api/v1/findings', params={'scan_id': run['scan_id']}).json() == []

    report = client.get(f'/api/v1/reports/{run["report_id"]}').json()
    limitations = next(section for section in report['sections'] if section['kind'] == 'limitations')

    assert 'proved nothing worth reporting' in limitations['body']


def test_autopilot_redirects_a_goal_mid_run(client: TestClient, lab: Lab) -> None:
    """
    Changing a run's goal while it goes tells the research the new text
    the same way the one it started with was told, and the report it
    ends with reflects the latest goal, not the one it started with.
    """

    defaulted = client.put('/api/v1/scan-defaults', json={
        'engines': ['crawler'], 'crawl': {'depth': 1, 'max_pages': 5}, 'access': {'enabled': False}, 'http': {'timeout': 5},
    })

    assert defaulted.status_code == 200, defaulted.text

    provider = create_provider(client)
    set_grants(client, provider['id'], preset='full_access')
    mind = Mind({
        'look':  [idea()],
        'check': [call('check_verdict', verdict='refuted', reason='These are public samples, not customer data.')],
    })
    client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: mind

    assert client.put(MODEL, json={'provider_id': provider['id'], 'confirm_sharing': True}).json()['ready'] is True

    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()['id']
    mind.scripts['test'] = [
        call('test_send', method='GET', url=f'{lab.url}/invoices?id=2', why='See whether invoice 2 is shown'),
        call(
            'hypothesis_verdict', verdict='confirmed', reason='Invoice 2 came back without signing in.', impact='Anybody reads every invoice.',
            proof={
                'request': {'method': 'GET', 'url': f'{lab.url}/invoices?id=2'},
                'expect':  [{'type': 'status', 'status': [200]}, {'type': 'word', 'words': ['customer-2']}],
                'control': {'method': 'GET', 'url': f'{lab.url}/invoices?id=9'},
            },
        ),
    ]

    client.app.state.container.autopilot.poll_interval = 0.05
    started = client.post(RUNS, json={'target_id': target, 'url': f'{lab.url}/', 'goal': 'Look for IDOR in the invoices'})

    assert started.status_code == 202, started.text
    run_id = started.json()['id']

    told_first = wait_for(lambda: any(
        entry['message'] == 'Told the research: Look for IDOR in the invoices' for entry in client.get(f'{RUNS}/{run_id}').json()['timeline']
    ))

    assert told_first
    assert client.get(f'{RUNS}/{run_id}').json()['goal_applied'] is True

    redirected = client.post(f'{RUNS}/{run_id}/goal', json={'goal': 'Also check for stored XSS'})

    assert redirected.status_code == 200, redirected.text
    assert redirected.json()['goal'] == 'Also check for stored XSS'
    assert redirected.json()['goal_applied'] is False

    told_second = wait_for(lambda: any(
        entry['message'] == 'Told the research: Also check for stored XSS' for entry in client.get(f'{RUNS}/{run_id}').json()['timeline']
    ))

    assert told_second

    run = wait(client, run_id)

    assert run['status'] == 'completed', run.get('error')
    assert run['goal'] == 'Also check for stored XSS'
    assert run['goal_applied'] is True

    report = client.get(f'/api/v1/reports/{run["report_id"]}').json()
    limitations = next(section for section in report['sections'] if section['kind'] == 'limitations')

    assert '**Goal:** Also check for stored XSS' in limitations['body']
    assert 'Look for IDOR in the invoices' not in limitations['body']
