"""
Report review tests: status transitions, finalising with a snapshot and
the lock, reopening, reviewer comments and snapshots.
"""

import hashlib

from fastapi.testclient import TestClient

from tests.reports_support import call, complete_pentest, create_report, engagement, get_report, move, report_url


def test_status_moves_through_review_and_final_locks(client: TestClient, workspace: dict) -> None:
    """
    draft → in_review → final; skipping review is refused; final stores
    a snapshot and locks every edit; reopening unlocks.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    url = report_url(report['id'])
    section = report['sections'][0]

    skipped = move(client, report['id'], 'final', expect=409)
    reviewing = move(client, report['id'], 'in_review')
    final = move(client, report['id'], 'final')
    snapshots = call(client, 'GET', f'{url}/snapshots')

    assert skipped['error']['code'] == 'invalid_state' and reviewing['status'] == 'in_review'
    assert final['status'] == 'final' and final['locked'] is True and final['finalized_at'] and final['snapshot_count'] == 1
    assert [(item['number'], item['reason'], item['status']) for item in snapshots] == [(1, 'final', 'final')]

    locked = [
        call(client, 'PATCH', url, expect=409, title='Changed'),
        call(client, 'PATCH', f'{url}/sections/{section["id"]}', expect=409, body='Changed'),
        call(client, 'POST', f'{url}/sections', expect=409, kind='custom'),
        call(client, 'DELETE', f'{url}/sections/{section["id"]}', expect=409),
        call(client, 'PUT', f'{url}/sections/order', expect=409, section_ids=[item['id'] for item in report['sections']]),
    ]
    comment = call(client, 'POST', f'{url}/comments', expect=201, body='Looks good', section_id=section['id'])

    assert {item['error']['code'] for item in locked} == {'invalid_state'} and comment['author'] == 'user'

    reopened = move(client, report['id'], 'draft')
    edited = call(client, 'PATCH', url, title='Changed after reopening')

    assert reopened['status'] == 'draft' and reopened['locked'] is False and edited['title'] == 'Changed after reopening'
    assert move(client, report['id'], 'draft')['status'] == 'draft'


def test_finalising_validates_unless_forced(client: TestClient, workspace: dict) -> None:
    """
    A report with blocking problems is not made final; the errors come
    back; force finalises anyway.
    """

    report = create_report(client, template='bug_bounty')

    move(client, report['id'], 'in_review')

    refused = move(client, report['id'], 'final', expect=409)
    forced = move(client, report['id'], 'final', force=True)
    codes = {item['code'] for item in refused['error']['details']['errors']}

    assert {'no_findings', 'missing_metadata'} <= codes and refused['error']['details']['confirm'] == 'force=true'
    assert forced['status'] == 'final'


def test_comments_on_report_and_sections(client: TestClient, workspace: dict) -> None:
    """
    Comments are listed oldest first, filtered by section or state,
    resolved and reopened, counted as open, and deleted with their
    section.
    """

    report = create_report(client, template='executive')
    url = report_url(report['id'])
    section = report['sections'][0]

    general = call(client, 'POST', f'{url}/comments', expect=201, body='Overall tone is fine.')
    pinned = call(client, 'POST', f'{url}/comments', expect=201, body='Name the client.', section_id=section['id'])
    stray = call(client, 'POST', f'{url}/comments', expect=404, body='Nowhere', section_id=99999)

    resolved = call(client, 'PATCH', f'{url}/comments/{general["id"]}', resolved=True)
    counted = get_report(client, report['id'])

    assert resolved['resolved'] is True and resolved['resolved_at'] and stray['error']['code'] == 'not_found'
    assert counted['open_comments'] == 1 and counted['sections'][0]['open_comments'] == 1
    assert [item['id'] for item in call(client, 'GET', f'{url}/comments')] == [general['id'], pinned['id']]
    assert [item['id'] for item in call(client, 'GET', f'{url}/comments', **{}) if not item['resolved']] == [pinned['id']]
    assert [item['id'] for item in client.get(f'{url}/comments', params={'section_id': section['id']}).json()] == [pinned['id']]
    assert [item['id'] for item in client.get(f'{url}/comments', params={'resolved': True}).json()] == [general['id']]
    assert call(client, 'PATCH', f'{url}/comments/{general["id"]}', resolved=False)['resolved_at'] is None

    call(client, 'DELETE', f'{url}/sections/{section["id"]}', expect=204)
    call(client, 'DELETE', f'{url}/comments/{general["id"]}', expect=204)

    assert call(client, 'GET', f'{url}/comments') == []


def test_snapshots_are_immutable_versions_with_checksums(client: TestClient, workspace: dict) -> None:
    """
    On-demand snapshots number up, carry the Markdown's SHA-256, the
    findings they hold and the label; the list leaves the content out.
    """

    data = engagement(client, workspace)
    report = create_report(client, finding_ids=[data['high']['id']])
    url = report_url(report['id'])

    first = call(client, 'POST', f'{url}/snapshots', expect=201, label='Draft for review')
    call(client, 'PATCH', url, title='Renamed')
    second = call(client, 'POST', f'{url}/snapshots', expect=201)
    listed = call(client, 'GET', f'{url}/snapshots')

    assert (first['number'], second['number']) == (1, 2) and first['label'] == 'Draft for review'
    assert first['checksum'] == hashlib.sha256(first['markdown'].encode('utf-8')).hexdigest() and first['size'] == len(first['markdown'].encode())
    assert first['finding_ids'] == [data['high']['id']] and first['title'] != second['title']
    assert [item['number'] for item in listed] == [2, 1] and 'markdown' not in listed[0]
    assert call(client, 'GET', f'{url}/snapshots/{first["id"]}')['markdown'] == first['markdown']
    assert call(client, 'GET', f'{url}/snapshots/99999', expect=404)['error']['code'] == 'not_found'


def test_a_final_report_is_frozen_against_later_finding_edits(client: TestClient, workspace: dict) -> None:
    """
    Once a report is final, editing or deleting its findings does not
    change what it renders or exports: it shows the version frozen at
    finalisation, so it never contradicts itself.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)

    move(client, report['id'], 'in_review')
    move(client, report['id'], 'final')

    before = call(client, 'GET', f'{report_url(report["id"])}/render', format='markdown')['content']

    assert 'Stored XSS in comments' in before

    call(client, 'PATCH', f'/api/v1/findings/{data["high"]["id"]}', title='CHANGED', severity='low')

    after = call(client, 'GET', f'{report_url(report["id"])}/render', format='markdown')['content']

    assert after == before
    assert 'Stored XSS in comments' in after and 'CHANGED' not in after

    call(client, 'DELETE', f'/api/v1/findings/{data["high"]["id"]}', expect=204)

    assert call(client, 'GET', f'{report_url(report["id"])}/render', format='markdown')['content'] == before

    reopened = move(client, report['id'], 'draft')

    assert reopened['locked'] is False
