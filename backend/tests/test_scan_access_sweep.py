"""
The authorization sweep a scan runs: it finds the same broken access
control the Access check tool finds (an exposed object reference, an open
admin route), leaves properly protected endpoints alone, and does not
record a weakness twice when the scan is run again.
"""

import pytest

from fastapi.testclient import TestClient

from app.services.access.service import AccessService
from tests.access_support import capture, make_account, practice_app


@pytest.fixture
def app():
    with practice_app() as running:
        yield running


@pytest.fixture
def accounts(client, vault, app):
    return {
        'alice': make_account(client, vault['id'], 'Alice', 'alice-token', 'customer'),
        'bob':   make_account(client, vault['id'], 'Bob', 'bob-token', 'customer'),
        'root':  make_account(client, vault['id'], 'Root', 'root-token', 'admin'),
    }


def sweep(client: TestClient, vault_id: int, scan_id=None) -> dict:
    container = client.app.state.container

    async def go():
        async with container.session_factory() as session:
            return await AccessService(session, container.bus, container.access).sweep(vault_id, scan_id=scan_id)

    return client.portal.call(go)


def scan_findings(client: TestClient, vault_id: int) -> list:
    rows = client.get(f'/api/v1/vaults/{vault_id}/findings').json()
    rows = rows if isinstance(rows, list) else rows.get('items', [])

    return [row for row in rows if row.get('cwe_id') in ('CWE-639', 'CWE-306')]


def test_a_scan_sweep_finds_broken_access_control(client, vault, app, accounts) -> None:
    capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    capture(client, vault['id'], app, '/admin/users', 'root-token', {'users': [{'id': 1, 'email': 'root@example.com', 'role': 'admin'}]})
    capture(client, vault['id'], app, '/api/me', 'alice-token', {'id': 11, 'name': 'Alice Brown', 'email': 'alice@example.com', 'role': 'customer'})

    result = sweep(client, vault['id'])

    assert result is not None
    assert len(result['finding_ids']) >= 2

    findings = scan_findings(client, vault['id'])
    urls = {row['affected_url'] for row in findings}

    assert any('/api/invoices/1' in url for url in urls)
    assert any('/admin/users' in url for url in urls)
    assert not any('/api/me' in url for url in urls)

    # The invoice leak must be reported as the customer who should not see
    # it (Bob), not the administrator whose access is legitimate.
    invoice = next(row for row in findings if '/api/invoices/1' in row['affected_url'])

    assert 'Bob' in invoice['title']
    assert 'Root' not in invoice['title']


def test_a_second_sweep_does_not_record_the_same_weakness_twice(client, vault, app, accounts) -> None:
    capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    first = sweep(client, vault['id'])
    before = len(scan_findings(client, vault['id']))

    second = sweep(client, vault['id'])
    after = len(scan_findings(client, vault['id']))

    assert first['finding_ids']
    assert set(second['finding_ids']) == set(first['finding_ids'])
    assert after == before


def test_a_vault_with_no_accounts_runs_no_sweep(client, vault, app) -> None:
    capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001'})

    assert sweep(client, vault['id']) is None
