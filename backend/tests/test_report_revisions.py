"""
Section history: a change keeps the version it replaces with who wrote
it, a burst of edits by the same writer keeps one version, a change by
someone else always keeps one, a restore puts a version back and keeps
the one it replaces, and a final report refuses restores.
"""

from datetime import timedelta

from fastapi.testclient import TestClient

from app.services.reports import revisions
from tests.annotations_support import workspace_url
from tests.reports_support import create_report, move
from tests.test_mcp import tool


def section_url(report_id: int, section_id: int) -> str:
    return f'{workspace_url()}/reports/{report_id}/sections/{section_id}'


def test_versions_are_kept_and_restored(client: TestClient, workspace: dict) -> None:
    report = create_report(client, title='Quarterly')
    created = client.post(f'{workspace_url()}/reports/{report["id"]}/sections', json={'kind': 'custom', 'title': 'Context', 'body': 'First draft'})

    assert created.status_code == 201, created.text

    section = created.json()
    url = section_url(report['id'], section['id'])

    client.patch(url, json={'body': 'Second draft'})
    client.patch(url, json={'body': 'Second draft, typing on'})
    tool(client, 'report_section_update', report_id=report['id'], section_id=section['id'], append='Agent paragraph')

    kept = client.get(f'{url}/revisions').json()

    assert [(row['body'], row['actor']) for row in kept] == [('Second draft, typing on', 'user'), ('First draft', 'user')]
    assert [row['body'] for row in tool(client, 'report_section_revisions', report_id=report['id'], section_id=section['id'])['revisions']] == ['Second draft, typing on', 'First draft']

    restored = client.post(f'{url}/revisions/{kept[-1]["id"]}/restore')

    assert restored.status_code == 200, restored.text
    assert restored.json()['body'] == 'First draft'
    assert client.get(f'{url}/revisions').json()[0]['body'] == 'Second draft, typing on\n\nAgent paragraph'

    move(client, report['id'], 'in_review')
    move(client, report['id'], 'final', force=True)

    assert client.post(f'{url}/revisions/{kept[0]["id"]}/restore').status_code == 409
    assert client.post(f'{url}/revisions/999999/restore').status_code in (404, 409)


def test_after_a_pause_the_same_writer_keeps_another_version(client: TestClient, workspace: dict, monkeypatch) -> None:
    monkeypatch.setattr(revisions, 'BURST', timedelta(0))

    report = create_report(client, title='Paused')
    section = client.post(f'{workspace_url()}/reports/{report["id"]}/sections', json={'kind': 'custom', 'title': 'Notes', 'body': 'One'}).json()
    url = section_url(report['id'], section['id'])

    for body in ('Two', 'Three', 'Three'):
        client.patch(url, json={'body': body})

    assert [row['body'] for row in client.get(f'{url}/revisions').json()] == ['Two', 'One']
