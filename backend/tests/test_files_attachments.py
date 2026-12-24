"""
Files attached to findings and reports: pinned revisions that retention
keeps, re-pinning, evidence that outlives a purged file, workspace isolation
and removal with the object.
"""

from pathlib import Path
from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target
from tests.files_support import create, files_url, get, limited_client, sha, write
from tests.reports_support import create_report, move


def attachments_url() -> str:
    """
    The attachments collection of a workspace.
    """

    return '/api/v1/attachments'


def attach(client: TestClient, file_id: int, kind: str, object_id: int, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Attach a file, expecting a status.
    """

    response = client.post(attachments_url(), json={'file_id': file_id, 'kind': kind, 'object_id': object_id, **fields})

    assert response.status_code == status, response.text

    return response.json()


def listed(client: TestClient, kind: str, object_id: int) -> List[Dict[str, Any]]:
    """
    The attachments of one object.
    """

    response = client.get(attachments_url(), params={'kind': kind, 'object_id': object_id})

    assert response.status_code == 200, response.text

    return response.json()


def test_attach_pins_the_current_revision(client: TestClient, workspace: dict) -> None:
    """
    An attachment pins the file as it was; later edits show as changed,
    and attaching again re-pins.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'])
    file = create(client, name='response.txt', text='token=abc')
    made = attach(client, file['id'], 'finding', issue['id'], note='the leaked token')

    assert made['revision'] == 1 and made['sha256'] == sha(b'token=abc') and made['note'] == 'the leaked token'
    assert made['object_label'] == issue['title'] and made['file_exists'] is True and made['changed'] is False

    write(client, file['id'], 'token=xyz')

    after = listed(client, 'finding', issue['id'])

    assert len(after) == 1 and after[0]['revision'] == 1 and after[0]['changed'] is True

    again = attach(client, file['id'], 'finding', issue['id'], status=200)

    assert again['id'] == made['id'] and again['revision'] == 2 and again['changed'] is False
    assert again['note'] == 'the leaked token'

    where = get(client, file['id'], '/attachments')

    assert [(item['kind'], item['object_id']) for item in where] == [('finding', issue['id'])]


def test_note_and_repin(client: TestClient, workspace: dict) -> None:
    """
    PATCH changes the note or re-pins; DELETE detaches and keeps the file.
    """

    report = create_report(client, title='Engagement')
    file = create(client, name='scope.txt', text='a')
    made = attach(client, file['id'], 'report', report['id'])

    write(client, file['id'], 'b')

    url = f'{attachments_url()}/{made["id"]}'
    noted = client.patch(url, json={'note': 'scope as agreed'}).json()

    assert noted['note'] == 'scope as agreed' and noted['revision'] == 1

    repinned = client.patch(url, json={'repin': True}).json()

    assert repinned['revision'] == 2 and repinned['note'] == 'scope as agreed'
    assert client.delete(url).status_code == 204
    assert listed(client, 'report', report['id']) == []
    assert get(client, file['id'])['name'] == 'scope.txt'


def test_evidence_outlives_a_purged_file(client: TestClient, workspace: dict) -> None:
    """
    Purging an attached file keeps the attachment with what it was.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'])
    file = create(client, name='dump.txt', text='secret')

    attach(client, file['id'], 'finding', issue['id'])

    assert client.delete(f'{files_url()}/{file["id"]}').status_code == 200
    assert client.post(f'{files_url()}/{file["id"]}/purge').status_code == 204

    kept = listed(client, 'finding', issue['id'])

    assert len(kept) == 1 and kept[0]['file_id'] is None and kept[0]['file_exists'] is False
    assert kept[0]['name'] == 'dump.txt' and kept[0]['sha256'] == sha(b'secret')

    repin = client.patch(f'{attachments_url()}/{kept[0]["id"]}', json={'repin': True})

    assert repin.status_code == 409 or repin.status_code == 400, repin.text


def test_trashed_and_unknown_files_are_refused(client: TestClient, workspace: dict) -> None:
    """
    A trashed file cannot be attached; an unknown file or
    object reads as not found.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'])
    file = create(client, name='a.txt', text='a')

    attach(client, 9999, 'finding', issue['id'], status=404)
    attach(client, file['id'], 'finding', 9999, status=404)

    assert client.get(attachments_url(), params={'kind': 'finding', 'object_id': 9999}).status_code == 404

    assert client.delete(f'{files_url()}/{file["id"]}').status_code == 200
    assert client.post(attachments_url(), json={'file_id': file['id'], 'kind': 'finding', 'object_id': issue['id']}).status_code in (400, 409)


def test_attachments_go_with_their_object(client: TestClient, workspace: dict) -> None:
    """
    Deleting a finding, a report or a finding's target removes its
    attachments and keeps the files.
    """

    host = target(client, '127.0.0.1')
    first = finding(client, host['id'], title='One')
    second = finding(client, host['id'], title='Two')
    report = create_report(client, title='R')
    file = create(client, name='e.txt', text='e')

    attach(client, file['id'], 'finding', first['id'])
    attach(client, file['id'], 'finding', second['id'])
    attach(client, file['id'], 'report', report['id'])

    assert client.delete(f'/api/v1/findings/{first["id"]}').status_code == 204
    assert client.delete(f'/api/v1/reports/{report["id"]}').status_code == 204
    assert len(get(client, file['id'], '/attachments')) == 1
    assert client.delete(f'/api/v1/targets/{host["id"]}').status_code == 204
    assert get(client, file['id'], '/attachments') == []


def test_retention_keeps_pinned_revisions(tmp_path: Path) -> None:
    """
    A pinned revision survives retention and does not count toward it.
    """

    with limited_client(tmp_path, FILES_REVISIONS_KEPT=2) as client:
        issue = finding(client, target(client, '127.0.0.1')['id'])
        file = create(client, name='log.txt', text='v1')

        attach(client, file['id'], 'finding', issue['id'])

        for text in ('v2', 'v3', 'v4'):
            write(client, file['id'], text)

        numbers = [item['number'] for item in get(client, file['id'], '/revisions')]

        assert numbers == [4, 3, 1]
        assert client.get(f'{files_url()}/{file["id"]}/revisions/1/content').content == b'v1'


def test_a_final_report_keeps_its_files(client: TestClient, workspace: dict) -> None:
    """
    A final (locked) report's files change only once it is reopened.
    """

    report = create_report(client, title='Locked')
    first = create(client, name='one.txt', text='1')
    second = create(client, name='two.txt', text='2')
    made = attach(client, first['id'], 'report', report['id'])

    move(client, report['id'], 'in_review')
    move(client, report['id'], 'final', force=True)

    assert client.post(attachments_url(), json={'file_id': second['id'], 'kind': 'report', 'object_id': report['id']}).status_code == 409
    assert client.delete(f'{attachments_url()}/{made["id"]}').status_code == 409
    assert len(listed(client, 'report', report['id'])) == 1


def test_rendered_reports_list_evidence_files(client: TestClient, workspace: dict) -> None:
    """
    A finding section lists its evidence files as pinned (name, revision,
    SHA-256, note), not as the file is now, and they count as evidence.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'], title='Token leak')
    file = create(client, name='response.txt', text='token=abc')

    attach(client, file['id'], 'finding', issue['id'], note='the leaked token')
    write(client, file['id'], 'token=xyz')

    report = create_report(client, template='pentest', finding_ids=[issue['id']])
    url = f'/api/v1/reports/{report["id"]}'
    content = client.get(f'{url}/render').json()['content']

    assert '#### Evidence files' in content
    assert f'`response.txt` (revision 1, 9 B), SHA-256 `{sha(b"token=abc")}` — the leaked token' in content

    issues = client.get(f'{url}/validate').json()

    assert 'no_evidence' not in {item['code'] for item in issues.get('warnings', [])}


def test_snapshots_keep_evidence_files() -> None:
    """
    A stored document reads its evidence files back, and an older one
    without them still reads.
    """

    from app.core.reports.document import DocSection, FileEvidenceData, ReportDocument, document_from

    item = FileEvidenceData(name='dump.bin', sha256='a' * 64, size=2048, revision=3, exists=False)
    stored = ReportDocument(title='R', template='pentest', status='draft', sections=[DocSection(1, 'finding', 'F', files=[item])]).to_dict()

    assert document_from(stored).sections[0].files == [item]

    del stored['sections'][0]['files']

    assert document_from(stored).sections[0].files == []
