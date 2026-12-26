"""
The change history of findings: status, severity, CVSS, severity
rationale and remediation due date changes are kept with the values before and after and who made
them (user, agent, bulk), unchanged values add nothing, and the history
goes with the finding.
"""

from datetime import date, timedelta

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, workspace_url
from tests.test_mcp import tool


XSS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'

READ = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'


def test_changes_are_kept_with_who_made_them(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    item = finding(client, host['id'])
    url = f'{workspace_url()}/findings/{item["id"]}'

    client.patch(url, json={'status': 'validated', 'severity': 'medium'})
    client.patch(url, json={'status': 'validated'})
    client.patch(url, json={'cvss_vector': XSS, 'severity_rationale': 'Stored for every visitor of the profile page'})
    tool(client, 'finding_update', finding_id=item['id'], cvss_vector=READ)
    client.post(f'{workspace_url()}/findings/batch', json={'ids': [item['id']], 'status': 'reported'})

    events = [(row['field'], row['before'], row['after'], row['actor']) for row in client.get(f'{url}/history').json()]

    assert events == [
        ('status', 'new', 'validated', 'user'),
        ('severity', 'info', 'medium', 'user'),
        ('due', None, (date.today() + timedelta(days=90)).isoformat(), 'phantom'),
        ('cvss', None, f'6.1 {XSS}', 'user'),
        ('rationale', None, 'Stored for every visitor of the profile page', 'user'),
        ('severity', 'medium', 'high', 'agent'),
        ('cvss', f'6.1 {XSS}', f'7.5 {READ}', 'agent'),
        ('status', 'validated', 'reported', 'user'),
    ]
    assert client.get(url).json()['severity_rationale'] == 'Stored for every visitor of the profile page'
    assert [row['field'] for row in tool(client, 'finding_history', finding_id=item['id'])['events']][-1] == 'status'

    assert client.delete(url).status_code == 204
    assert client.get(f'{url}/history').status_code == 404
