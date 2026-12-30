"""
The authorization sweep a scan runs: it finds the same broken access
control the Access check tool finds (an exposed object reference, an open
admin route), leaves properly protected endpoints alone, and does not
record a weakness twice when the scan is run again.
"""

from types import SimpleNamespace

import pytest

from aiohttp import web
from fastapi.testclient import TestClient

from app.models import FlowSource
from app.services.access.service import AccessService, cover_flows
from tests.access_support import INVOICES, access_url, account_of, capture, make_account, practice_app
from tests.provider_support import wait_for
from tests.scan_lab import Lab, serving


def _flow(id, scheme, port, path, authed=True, method='GET', host='127.0.0.1', status=200, source=FlowSource.PROXY, label=None):
    headers = [['Authorization', 'Bearer t']] if authed else []
    return SimpleNamespace(id=id, method=method, scheme=scheme, host=host, port=port, path=path, request_headers=headers, status_code=status, source=source, session_label=label)


def test_cover_flows_keeps_each_scheme_and_port_but_collapses_repeats() -> None:
    flows = [
        _flow(1, 'http', 8097, '/api/orders/1'),
        _flow(2, 'http', 8097, '/api/orders/1'),   # a repeat of the same endpoint
        _flow(3, 'http', 8097, '/api/orders/1'),
        _flow(4, 'https', 8444, '/api/orders/1'),  # same path, other scheme/port
    ]

    kept = cover_flows(flows)
    endpoints = {(f.scheme, f.port, f.path) for f in kept}

    assert endpoints == {('http', 8097, '/api/orders/1'), ('https', 8444, '/api/orders/1')}
    assert len(kept) == 2


def test_cover_flows_prefers_a_signed_in_capture() -> None:
    flows = [
        _flow(1, 'https', 8444, '/api/orders/1', authed=False),
        _flow(2, 'https', 8444, '/api/orders/1', authed=True),
    ]

    kept = cover_flows(flows)

    assert len(kept) == 1
    assert kept[0].id == 2


def test_cover_flows_prefers_a_capture_that_was_answered() -> None:
    flows = [
        _flow(1, 'https', 8444, '/api/orders/1', status=404),
        _flow(2, 'https', 8444, '/api/orders/1', authed=False),
        _flow(3, 'https', 8444, '/api/orders/1'),
    ]

    assert [flow.id for flow in cover_flows(flows)] == [3]


@pytest.mark.parametrize('label', ['p1', 'signed out'])
def test_cover_flows_ignores_what_an_earlier_check_sent(label) -> None:
    """
    A public page a check sent as an account would otherwise look like a
    signed-in page of that account on the next scan.
    """

    flows = [
        _flow(1, 'http', 8097, '/contact', authed=False),
        _flow(2, 'http', 8097, '/contact', source=FlowSource.REPLAY, label=label),
    ]

    assert [flow.id for flow in cover_flows(flows)] == [1]


def test_cover_flows_keeps_a_request_the_user_replayed() -> None:
    assert [flow.id for flow in cover_flows([_flow(1, 'http', 8097, '/a', source=FlowSource.REPLAY)])] == [1]


def test_cover_flows_filters_by_host() -> None:
    flows = [_flow(1, 'http', 8097, '/a', host='good'), _flow(2, 'http', 8097, '/a', host='bad')]

    kept = cover_flows(flows, hosts={'good'})

    assert [f.host for f in kept] == ['good']


@pytest.fixture
def app():
    with practice_app() as running:
        yield running


@pytest.fixture
def accounts(client, workspace, app):
    return {
        'alice': make_account(client, 'Alice', 'alice-token', 'customer'),
        'bob':   make_account(client, 'Bob', 'bob-token', 'customer'),
        'root':  make_account(client, 'Root', 'root-token', 'admin'),
    }


def sweep(client: TestClient, scan_id=None) -> dict:
    container = client.app.state.container

    async def go():
        async with container.session_factory() as session:
            return await AccessService(session, container.bus, container.access).sweep(scan_id=scan_id)

    return client.portal.call(go)


def scan_findings(client: TestClient, ) -> list:
    rows = client.get('/api/v1/findings').json()
    rows = rows if isinstance(rows, list) else rows.get('items', [])

    return [row for row in rows if row.get('cwe_id') in ('CWE-639', 'CWE-306')]


def test_a_scan_sweep_finds_broken_access_control(client, workspace, app, accounts) -> None:
    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    capture(client, app, '/admin/users', 'root-token', {'users': [{'id': 1, 'email': 'root@example.com', 'role': 'admin'}]})
    capture(client, app, '/api/me', 'alice-token', {'id': 11, 'name': 'Alice Brown', 'email': 'alice@example.com', 'role': 'customer'})

    result = sweep(client)

    assert result is not None
    assert len(result['finding_ids']) >= 2

    findings = scan_findings(client)
    urls = {row['affected_url'] for row in findings}

    assert any('/api/invoices/1' in url for url in urls)
    assert any('/admin/users' in url for url in urls)
    assert not any('/api/me' in url for url in urls)

    # The invoice leak must be reported as the customer who should not see
    # it (Bob), not the administrator whose access is legitimate.
    invoice = next(row for row in findings if '/api/invoices/1' in row['affected_url'])

    assert 'Bob' in invoice['title']
    assert 'Root' not in invoice['title']
    assert '403' in invoice['remediation']


def test_a_leak_is_found_when_an_earlier_capture_of_the_page_failed(client, workspace, app, accounts) -> None:
    capture(client, app, '/api/invoices/1', 'alice-token', {'error': 'not found'}, status=404)
    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    assert sweep(client)['finding_ids']


def test_a_sweep_leaves_out_addresses_that_answered_with_an_error(client, workspace, app, accounts) -> None:
    """
    A scan leaves many probes of pages that do not exist in the history;
    nothing there can leak, so nothing is sent for them.
    """

    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    capture(client, app, '/.env', 'alice-token', 'missing', status=404)
    capture(client, app, '/api/stock', 'alice-token', {'error': 'id is required'}, status=400)

    check = client.get(f'{access_url()}/{sweep(client)["check_id"]}').json()

    assert [row['path'] for row in check['rows']] == ['/api/invoices/1']


def test_a_sweep_keeps_a_refused_request(client, workspace, app, accounts) -> None:
    """
    A 403 may be a session that ended; its owner is asked again.
    """

    capture(client, app, '/api/invoices/1', 'alice-token', {'error': 'forbidden'}, status=403)

    assert sweep(client)['finding_ids']


def test_a_second_sweep_does_not_record_the_same_weakness_twice(client, workspace, app, accounts) -> None:
    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    first = sweep(client)
    before = len(scan_findings(client))

    second = sweep(client)
    after = len(scan_findings(client))

    assert first['finding_ids']
    assert set(second['finding_ids']) == set(first['finding_ids'])
    assert after == before


def test_a_workspace_with_no_accounts_says_why_it_was_skipped(client, workspace, app) -> None:
    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001'})

    assert sweep(client) == {'skipped': 'no_accounts'}


def test_a_workspace_with_accounts_but_no_requests_is_skipped(client, workspace, app, accounts) -> None:
    assert sweep(client) == {'skipped': 'no_requests'}


def test_a_scan_sweep_does_not_recreate_a_deleted_target(client, workspace, app, accounts) -> None:
    """
    A sweep that is part of a scan never brings back a target the user
    deleted mid-scan: it records nothing for a host that has no target and
    creates no target of its own.
    """

    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    first = sweep(client, scan_id=None)

    assert first['finding_ids']

    host = client.get('/api/v1/findings').json()
    rows = host if isinstance(host, list) else host.get('items', [])
    target_id = next(row['target_id'] for row in rows if row.get('cwe_id') in ('CWE-639', 'CWE-306'))

    assert client.delete(f'/api/v1/targets/{target_id}').status_code == 204

    again = sweep(client, scan_id=999)

    assert again['finding_ids'] == []
    assert client.get('/api/v1/targets').json() == []
    assert scan_findings(client) == []


@pytest.mark.parametrize('status', ['false_positive', 'wont_fix', 'resolved'])
def test_a_sweep_does_not_bring_back_a_dismissed_weakness(client, workspace, app, accounts, status) -> None:
    capture(client, app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    first = sweep(client)['finding_ids']

    assert client.post('/api/v1/findings/batch', json={'ids': first, 'status': status}).status_code == 200

    again = sweep(client)

    assert again['finding_ids'] == []
    assert [row['id'] for row in scan_findings(client)] == first


GATE = 'gate-7f3a91c2'


def gated(name: str):
    """
    A shop behind a gateway: nothing is answered without the gateway's
    header, and behind it any signed-in account reads any invoice.
    """

    def answer(lab: Lab, request: web.Request) -> web.Response:
        account = account_of(request)
        lab.requests.append((request.path, request.headers.get(name), account['name'] if account else None))

        if request.headers.get(name) != GATE:
            return web.json_response({'error': 'gateway'}, status=403)

        if account is None:
            return web.json_response({'error': 'login required'}, status=401)

        return web.json_response(INVOICES['1']) if request.path == '/api/invoices/1' else web.json_response({'error': 'not found'}, status=404)

    return answer


def scan_with(client: TestClient, lab: Lab, name: str) -> list:
    """
    Scan the invoice as Alice with one extra header, Bob saved beside her.

    Returns:
        The access findings of the scan.
    """

    alice = make_account(client, 'Alice', 'alice-token', 'customer')
    make_account(client, 'Bob', 'bob-token', 'customer')
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()

    started = client.post('/api/v1/scans', json={
        'target_id': target['id'],
        'url':       f'{lab.url}/api/invoices/1',
        'config':    {
            'engines': ['crawler'],
            'crawl':   {'depth': 0, 'max_pages': 1, 'browser': False, 'api_metadata': False},
            'http':    {'headers': {name: GATE}, 'session_profile_id': alice},
        },
    })

    assert started.status_code == 202, started.text

    address = f'/api/v1/scans/{started.json()["id"]}'
    scan = wait_for(lambda: next((row for row in [client.get(address).json()] if row['status'] in ('completed', 'failed')), None), 60)

    assert scan['status'] == 'completed'
    assert scan['result_summary']['access']['status'] == 'ran'

    return scan_findings(client)


@pytest.mark.parametrize('name', ['X-Team-Key', 'X-Gateway-Token'])
def test_a_scan_behind_a_gateway_still_compares_the_accounts(client, workspace, name) -> None:
    """
    The site answers only requests that carry the scan's own extra header,
    whether or not its name looks like a login.
    """

    with serving(Lab(mode='gated'), gated(name)) as lab:
        findings = scan_with(client, lab, name)

    assert ('/api/invoices/1', GATE, 'Bob Carter') in lab.requests
    assert ['Bob' in row['title'] for row in findings] == [True]


def test_an_extra_header_that_is_a_login_is_never_sent_as_somebody_else(client, workspace) -> None:
    """
    The header alone opens the invoice, so Bob would seem to read it.
    """

    def answer(lab: Lab, request: web.Request) -> web.Response:
        account = account_of(request)
        lab.requests.append((request.headers.get('X-Auth-Token'), account['name'] if account else None))

        if request.headers.get('X-Auth-Token') != GATE:
            return web.json_response({'error': 'login required'}, status=401)

        return web.json_response(INVOICES['1'])

    with serving(Lab(mode='login'), answer) as lab:
        findings = scan_with(client, lab, 'X-Auth-Token')

    assert (None, 'Bob Carter') in lab.requests
    assert (GATE, 'Bob Carter') not in lab.requests
    assert findings == []
