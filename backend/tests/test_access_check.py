"""
Access checks end to end, against a practice application with real
per-user behaviour: the matrix separates a broken object reference and an
administration route left open from a response that is genuinely public
or genuinely protected.
"""

import pytest

from tests.access_support import capture, make_account, practice_app, row_for, run_check, wait


@pytest.fixture
def app():
    """
    The practice application.
    """

    with practice_app() as running:
        yield running


@pytest.fixture
def accounts(client, vault, app):
    """
    Alice (the capturing account), Bob and Root saved as accounts.
    """

    return {
        'alice': make_account(client, vault['id'], 'Alice', 'alice-token', 'customer'),
        'bob':   make_account(client, vault['id'], 'Bob', 'bob-token', 'customer'),
        'root':  make_account(client, vault['id'], 'Root', 'root-token', 'admin'),
    }


def owner(accounts, name):
    return f'p{accounts[name]}'


def test_idor_invoice_is_exposed(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})

    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'), trusted=[owner(accounts, 'root')])
    row = row_for(check, '/api/invoices/1')

    assert row['state'] == 'exposed'
    assert row['cells'][owner(accounts, 'bob')]['verdict'] == 'same'
    assert row['cells']['signed_out']['verdict'] == 'refused'


def test_admin_route_open_to_customer_is_exposed(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/admin/users', 'root-token', {'users': [{'id': 1, 'email': 'root@example.com', 'role': 'admin'}]})

    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'root'))
    row = row_for(check, '/admin/users')

    assert row['state'] == 'exposed'
    assert row['facts']['admin'] is True
    assert row['cells'][owner(accounts, 'bob')]['verdict'] == 'same'


def test_protected_endpoint_stays_quiet(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/api/me', 'alice-token', {'id': 11, 'name': 'Alice Brown', 'email': 'alice@example.com', 'role': 'customer'})

    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'))
    row = row_for(check, '/api/me')

    assert row['state'] == 'protected'
    assert row['cells']['signed_out']['verdict'] == 'refused'
    assert row['cells'][owner(accounts, 'bob')]['verdict'] == 'different'


def test_public_page_is_public_not_a_finding(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/', 'alice-token', '<html><body><h1>Shop</h1><p>Welcome to the public store.</p></body></html>', status=200)

    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'))
    row = row_for(check, '/')

    assert row['state'] == 'public'


def test_leak_served_signed_out_is_open(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/api/leak', 'root-token', {'customers': [{'email': 'alice@example.com', 'name': 'Alice Brown'}, {'email': 'bob@example.com', 'name': 'Bob Carter'}]})

    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'root'))
    row = row_for(check, '/api/leak')

    assert row['state'] in ('open', 'public')
    assert row['cells']['signed_out']['verdict'] == 'same'


def test_finding_from_exposed_row_links_both_requests(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'), trusted=[owner(accounts, 'root')])
    row = row_for(check, '/api/invoices/1')

    response = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/finding", json={'account': owner(accounts, 'bob')})

    assert response.status_code == 201, response.text
    body = response.json()

    assert body['finding_id']
    assert 'INV-1001' not in body['title']
    assert body['row']['finding_id'] == body['finding_id']


def test_expected_mark_persists_and_quiets_rerun(client, vault, app, accounts):
    captured = capture(client, vault['id'], app, '/admin/users', 'root-token', {'users': [{'id': 1, 'email': 'root@example.com', 'role': 'admin'}]})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'root'))
    row = row_for(check, '/admin/users')

    marked = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/expected")

    assert marked.status_code == 200, marked.text
    assert marked.json()['state'] == 'expected'

    again = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rerun")

    assert again.status_code == 201, again.text
    rerun = wait(client, vault['id'], again.json()['id'])

    assert row_for(rerun, '/admin/users')['state'] == 'expected'


def test_each_request_is_compared_with_its_own_owner(client, vault, app, accounts):
    """
    One check over requests of two accounts: neither owner is reported as
    having leaked its own data.
    """

    ana = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    root = capture(client, vault['id'], app, '/admin/users', 'root-token', {'users': [{'id': 1, 'email': 'root@example.com', 'role': 'admin'}]})
    check = run_check(client, vault['id'], [ana, root], trusted=[owner(accounts, 'root')])
    invoice, admin = row_for(check, '/api/invoices/1'), row_for(check, '/admin/users')

    assert invoice['owner'] == owner(accounts, 'alice') and invoice['cells'][owner(accounts, 'alice')]['verdict'] == 'owner'
    assert admin['owner'] == owner(accounts, 'root') and admin['cells'][owner(accounts, 'root')]['verdict'] == 'owner'
    assert admin['cells'][owner(accounts, 'alice')]['verdict'] == 'same'


def test_a_non_leak_row_cannot_become_a_finding(client, vault, app, accounts):
    """
    A request nobody improperly reached (only the owner) is refused as a
    finding, even asked for directly: the UI offers it only for leaks.
    """

    captured = capture(client, vault['id'], app, '/api/me', 'alice-token', {'id': 2, 'email': 'alice@example.com'})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'))
    row = row_for(check, '/api/me')

    assert row['state'] == 'protected'

    response = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/finding", json={'account': owner(accounts, 'bob')})

    assert response.status_code == 409, response.text
    assert 'leak' in response.json()['error']['message'].lower()


def test_recording_a_finding_twice_returns_the_same_finding(client, vault, app, accounts):
    """
    A second request to turn the same row into a finding is idempotent:
    it returns the finding already recorded, and no duplicate is made.
    """

    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'), trusted=[owner(accounts, 'root')])
    row = row_for(check, '/api/invoices/1')
    route = f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/finding"

    first = client.post(route, json={'account': owner(accounts, 'bob')})
    second = client.post(route, json={'account': owner(accounts, 'bob')})

    assert first.status_code == 201, first.text
    assert second.status_code in (200, 201), second.text
    assert second.json()['finding_id'] == first.json()['finding_id']

    listed = client.get(f"/api/v1/vaults/{vault['id']}/findings").json()

    assert sum(1 for item in listed if item['id'] == first.json()['finding_id']) == 1
    assert len([item for item in listed if item['title'] == first.json()['title']]) == 1


def test_finding_url_keeps_the_target_port(client, vault, app, accounts):
    """
    The recorded finding points at the exact endpoint, port included, not
    at port 80.
    """

    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'), trusted=[owner(accounts, 'root')])
    row = row_for(check, '/api/invoices/1')

    created = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/finding", json={'account': owner(accounts, 'bob')})

    assert created.status_code == 201, created.text

    finding = client.get(f"/api/v1/vaults/{vault['id']}/findings/{created.json()['finding_id']}").json()

    assert finding['affected_url'] == f'http://127.0.0.1:{app.port}/api/invoices/1'


def test_cross_account_finding_is_mapped_to_broken_access_control(client, vault, app, accounts):
    """
    A cross-account leak is recorded as CWE-639, so it cross-references
    OWASP A01 Broken Access Control.
    """

    captured = capture(client, vault['id'], app, '/api/invoices/1', 'alice-token', {'invoice': 'INV-1001', 'owner': 'alice@example.com', 'amount': 4210.75})
    check = run_check(client, vault['id'], [captured], owner=owner(accounts, 'alice'), trusted=[owner(accounts, 'root')])
    row = row_for(check, '/api/invoices/1')

    created = client.post(f"/api/v1/vaults/{vault['id']}/access-checks/{check['id']}/rows/{row['id']}/finding", json={'account': owner(accounts, 'bob')})

    assert created.status_code == 201, created.text

    finding = client.get(f"/api/v1/vaults/{vault['id']}/findings/{created.json()['finding_id']}").json()

    assert finding['cwe_id'] == 'CWE-639'
