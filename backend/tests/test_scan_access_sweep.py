"""
The authorization sweep a scan runs: it finds the same broken access
control the Access check tool finds (an exposed object reference, an open
admin route), leaves properly protected endpoints alone, and does not
record a weakness twice when the scan is run again.
"""

from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from app.services.access.service import AccessService, cover_flows
from tests.access_support import capture, make_account, practice_app


def _flow(id, scheme, port, path, authed=True, method='GET', host='127.0.0.1'):
    headers = [['Authorization', 'Bearer t']] if authed else []
    return SimpleNamespace(id=id, method=method, scheme=scheme, host=host, port=port, path=path, request_headers=headers)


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
