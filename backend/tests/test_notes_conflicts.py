"""
Edit conflicts on notes: a save that starts from an older version of the
note is refused with 409 `stale` instead of replacing a change made
meanwhile; saving from the current version, or without a base, works,
and the replaced text stays in the revision history.
"""

import time

from fastapi.testclient import TestClient


def test_a_stale_save_is_refused_and_a_current_one_works(client: TestClient, workspace: dict) -> None:
    base = '/api/v1/notes'
    note = client.post(base, json={'title': 'Plan', 'body': 'first'}).json()
    opened = note['updated_at']

    time.sleep(0.01)
    elsewhere = client.patch(f'{base}/{note["id"]}', json={'body': 'changed by an agent'}).json()

    stale = client.patch(f'{base}/{note["id"]}', json={'body': 'my edit', 'base_updated_at': opened})

    assert stale.status_code == 409 and stale.json()['error']['details']['reason'] == 'stale'
    assert client.get(f'{base}/{note["id"]}').json()['body'] == 'changed by an agent'

    current = client.patch(f'{base}/{note["id"]}', json={'body': 'my edit', 'base_updated_at': elsewhere['updated_at']})

    assert current.status_code == 200 and current.json()['body'] == 'my edit'
    assert client.patch(f'{base}/{note["id"]}', json={'pinned': True, 'base_updated_at': opened}).status_code == 200



def test_keeping_mine_keeps_theirs_in_the_history(client: TestClient, workspace: dict) -> None:
    base = '/api/v1/notes'
    note = client.post(base, json={'title': 'Plan', 'body': 'first'}).json()
    theirs = client.patch(f'{base}/{note["id"]}', json={'body': 'their version'}).json()

    kept = client.patch(f'{base}/{note["id"]}', json={'body': 'my version', 'base_updated_at': theirs['updated_at'], 'resolve_conflict': True})
    history = client.get(f'{base}/{note["id"]}/revisions').json()
    bodies = [client.get(f'{base}/{note["id"]}/revisions/{item["id"]}').json()['body'] for item in history]

    assert kept.status_code == 200 and kept.json()['body'] == 'my version'
    assert 'their version' in bodies and 'my version' in bodies


def test_a_stale_section_save_is_refused(client: TestClient, workspace: dict) -> None:
    from tests.reports_support import create_report, report_url

    report = create_report(client, template='bug_bounty', title='Draft')
    section = report['sections'][0]
    url = f'{report_url(report["id"])}/sections/{section["id"]}'
    opened = client.get(f'{report_url(report["id"])}').json()['sections'][0]['updated_at'] or '2000-01-01T00:00:00Z'

    time.sleep(1.1)
    client.patch(url, json={'body': 'changed by an agent'})

    stale = client.patch(url, json={'body': 'my edit', 'base_updated_at': opened})

    assert stale.status_code == 409 and stale.json()['error']['details']['reason'] == 'stale'
    assert client.patch(url, json={'body': 'my edit', 'resolve_conflict': True}).status_code == 200

    bodies = [item['body'] for item in client.get(f'{url}/revisions').json()]

    assert 'changed by an agent' in bodies
