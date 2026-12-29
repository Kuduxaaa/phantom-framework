"""
Remediation deadlines and risk acceptance: the due date from severity
when a finding is validated, manual dates, overdue findings and their
filter, acceptances that stop counting overdue until they expire, the
history, and that only the user can accept a risk.
"""

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token
from tests.annotations_support import workspace_url
from tests.notes_support import run_sql
from tests.reports_support import call, finding, target


def one(client: TestClient, workspace: dict, **fields) -> dict:
    """
    A finding on the workspace's one test target.
    """

    existing = client.get(f'{workspace_url()}/targets').json()
    owner = existing[0] if existing else target(client, '127.0.0.1')

    return finding(client, owner['id'], **fields)


def url(workspace: dict, finding_id: int) -> str:
    return f'{workspace_url()}/findings/{finding_id}'


def test_validating_starts_the_clock_from_severity(client: TestClient, workspace: dict) -> None:
    high = one(client, workspace, title='SQL injection', severity='high')
    info = one(client, workspace, title='Banner', severity='info')

    validated = call(client, 'PATCH', url(workspace, high['id']), status='validated')
    noted = call(client, 'PATCH', url(workspace, info['id']), status='validated')

    assert validated['remediation_due'] == (date.today() + timedelta(days=30)).isoformat()
    assert noted['remediation_due'] is None
    assert any(row['field'] == 'due' for row in client.get(f'{url(workspace, high["id"])}/history').json())


def test_validating_many_starts_their_clocks_too(client: TestClient, workspace: dict) -> None:
    ids = [one(client, workspace, title=title, severity='high')['id'] for title in ('SQL injection', 'Stored XSS')]

    assert client.post(f'{workspace_url()}/findings/batch', json={'ids': ids, 'status': 'validated'}).status_code == 200

    expected = (date.today() + timedelta(days=30)).isoformat()

    assert [client.get(url(workspace, finding_id)).json()['remediation_due'] for finding_id in ids] == [expected, expected]


def test_a_manual_date_wins_and_overdue_is_listed(client: TestClient, workspace: dict) -> None:
    late = one(client, workspace, title='Stored XSS', severity='medium')
    fine = one(client, workspace, title='Missing header', severity='low')

    past = (date.today() - timedelta(days=3)).isoformat()
    updated = call(client, 'PATCH', url(workspace, late['id']), remediation_due=past, status='validated')
    call(client, 'PATCH', url(workspace, fine['id']), status='validated')

    overdue = client.get(f'{workspace_url()}/findings', params={'overdue': True}).json()

    assert updated['remediation_due'] == past and updated['overdue'] is True
    assert [row['id'] for row in overdue] == [late['id']]

    resolved = call(client, 'PATCH', url(workspace, late['id']), status='resolved')

    assert resolved['overdue'] is False


def test_an_acceptance_stops_overdue_until_it_expires(client: TestClient, workspace: dict) -> None:
    late = one(client, workspace, title='Weak TLS', severity='high')
    call(client, 'PATCH', url(workspace, late['id']), remediation_due=(date.today() - timedelta(days=1)).isoformat(), status='validated')

    until = (date.today() + timedelta(days=60)).isoformat()
    accepted = call(client, 'POST', f'{url(workspace, late["id"])}/risk-acceptance', reason='Legacy system, isolated network, replaced in Q2.', approved_by='CISO', until=until)

    assert accepted['risk_accepted'] is True and accepted['overdue'] is False and accepted['risk_accepted_by'] == 'CISO'
    assert client.get(f'{workspace_url()}/findings', params={'overdue': True}).json() == []

    run_sql(client, 'UPDATE findings SET risk_accepted_until = :until WHERE id = :id', until=date.today() - timedelta(days=1), id=late['id'])
    lapsed = client.get(url(workspace, late['id'])).json()

    assert lapsed['risk_accepted'] is False and lapsed['overdue'] is True

    revoked = client.delete(f'{url(workspace, late["id"])}/risk-acceptance').json()
    risk = [row for row in client.get(f'{url(workspace, late["id"])}/history').json() if row['field'] == 'risk']

    assert revoked['risk_accepted_until'] is None
    assert [row['after'] for row in risk] == [f'accepted until {until} by CISO', 'revoked']


def test_acceptances_are_bounded_and_the_users_alone(client: TestClient, workspace: dict) -> None:
    item = one(client, workspace, title='Open redirect', severity='medium')
    endpoint = f'{url(workspace, item["id"])}/risk-acceptance'
    body = {'reason': 'Accepted for this release only.', 'approved_by': 'Lead'}

    too_long = client.post(endpoint, json={**body, 'until': (date.today() + timedelta(days=400)).isoformat()})
    past = client.post(endpoint, json={**body, 'until': (date.today() - timedelta(days=1)).isoformat()})
    short = client.post(endpoint, json={**body, 'reason': 'ok', 'until': (date.today() + timedelta(days=5)).isoformat()})
    token, _ = issue_token(client, preset='full_access')
    agent = client.post(endpoint, headers=bearer(token), json={**body, 'until': (date.today() + timedelta(days=5)).isoformat()})

    assert too_long.status_code == 422 and past.status_code == 422 and short.status_code == 422
    assert agent.status_code == 403
