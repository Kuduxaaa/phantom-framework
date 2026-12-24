"""
Finding assignment: a finding is assigned to a name one at a time or in
bulk (also by agents), listed by assignee or as unassigned, unassigned
with an empty name, and every change is in its history.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, workspace_url
from tests.test_mcp import tool


def test_assign_filter_and_unassign(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    first, second, third = (finding(client, host['id'], title=title) for title in ('One', 'Two', 'Three'))
    base = f'{workspace_url()}/findings'

    assert client.patch(f'{base}/{first["id"]}', json={'assignee': '  Nino  '}).json()['assignee'] == 'Nino'
    assert client.post(f'{base}/batch', json={'ids': [second['id'], third['id']], 'assignee': 'Giorgi'}).json() == {'updated': 2}

    def titles(**query) -> list:
        return sorted(row['title'] for row in client.get(base, params=query).json())

    assert titles(assignee='nino') == ['One']
    assert titles(assignee='Giorgi') == ['Three', 'Two']
    assert titles(assignee='-') == []

    client.post(f'{base}/batch', json={'ids': [third['id']], 'assignee': ''})
    tool(client, 'finding_update', finding_id=second['id'], assignee='Nino')

    assert titles(assignee='-') == ['Three']
    assert sorted(row['title'] for row in tool(client, 'finding_list', assignee='Nino')) == ['One', 'Two']

    history = [(row['field'], row['before'], row['after'], row['actor']) for row in client.get(f'{base}/{second["id"]}/history').json()]

    assert history == [('assignee', None, 'Giorgi', 'user'), ('assignee', 'Giorgi', 'Nino', 'agent')]
    assert client.post(f'{base}/batch', json={'ids': [first['id']]}).status_code == 422
