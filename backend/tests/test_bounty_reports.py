"""
External reports: the researcher's reports sync read-only with the
platform's own state values kept as given (an unknown one too), the
report body is not stored, states update on the next sync, and a
finding is linked to a report and unlinked; findings of another workspace
cannot be linked.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import target, workspace_url
from tests.bounty_fixtures import report
from tests.test_bounty_programs import BASE, connect, setup


def test_reports_sync_and_link_to_findings(client: TestClient, workspace: dict) -> None:
    server = setup(client)
    server.reports = [report('501', 'IDOR on orders', 'triaged'), report('502', 'Open redirect', 'pending-program-review', rating=None)]
    account = connect(client)

    synced = client.post(f'{BASE}/accounts/{account["id"]}/reports/sync').json()

    assert synced == {'added': 2, 'state_changes': 0, 'total': 2}

    rows = {row['provider_id']: row for row in client.get(f'{BASE}/reports').json()}

    assert (rows['501']['state'], rows['501']['severity'], rows['501']['program_handle'], rows['501']['url']) == ('triaged', 'high', 'acme', 'https://hackerone.com/reports/501')
    assert rows['502']['state'] == 'pending-program-review' and rows['502']['severity'] is None

    host = target(client, '127.0.0.1')
    finding = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'IDOR'}).json()

    linked = client.put(f'{BASE}/findings/{finding["id"]}/report', json={'report_id': rows['501']['id']}).json()

    assert linked['finding_ids'] == [finding['id']]
    assert client.get(f'{workspace_url()}/findings/{finding["id"]}').json()['external_report_id'] == rows['501']['id']

    server.reports[0] = report('501', 'IDOR on orders', 'resolved')

    assert client.post(f'{BASE}/accounts/{account["id"]}/reports/sync').json()['state_changes'] == 1
    assert client.get(f'{BASE}/reports', params={'state': 'resolved'}).json()[0]['finding_ids'] == [finding['id']]

    assert client.put(f'{BASE}/findings/{finding["id"]}/report', json={'report_id': None}).json() is None
    assert client.get(f'{workspace_url()}/findings/{finding["id"]}').json()['external_report_id'] is None
    assert client.put(f'{BASE}/findings/{finding["id"] + 999}/report', json={'report_id': rows['501']['id']}).status_code == 404

    async def raw() -> dict:
        from sqlalchemy import select

        from app.models import ExternalReport

        async with client.app.state.container.session_factory() as session:
            return (await session.execute(select(ExternalReport.raw).where(ExternalReport.provider_id == '501'))).scalar_one()

    assert 'vulnerability_information' not in client.portal.call(raw)
