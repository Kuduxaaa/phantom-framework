"""
Report section tests: add, change, append, remove, reorder, refresh,
finding data read live and frozen by a snapshot.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import vault_url
from tests.notes_support import patch as patch_note
from tests.reports_support import call, create_report, engagement, get_report, report_url, sections_of


def test_add_change_and_remove_sections(client: TestClient, vault: dict) -> None:
    """
    Sections are added at a position, changed field by field, and
    removed with positions closed up; a finding section takes the
    finding's title and needs a finding of the vault.
    """

    data = engagement(client, vault)
    report = create_report(client, vault['id'])
    url = report_url(vault['id'], report['id'])

    first = call(client, 'POST', f'{url}/sections', expect=201, kind='impact', body='Real impact.', position=0)
    found = call(client, 'POST', f'{url}/sections', expect=201, kind='finding', finding_id=data['high']['id'], evidence_flow_ids=[data['flows'][0]])
    needs = call(client, 'POST', f'{url}/sections', expect=422, kind='finding')
    stray = call(client, 'POST', f'{url}/sections', expect=422, kind='finding', finding_id=4242)
    changed = call(client, 'PATCH', f'{url}/sections/{first["id"]}', title='Business impact', included=False)

    assert first['position'] == 0 and first['title'] == 'Impact' and first['actor'] == 'user'
    assert found['title'] == 'Stored XSS in comments' and found['finding']['exists'] is True and found['evidence_flow_ids'] == [data['flows'][0]]
    assert needs['error']['details'] == {'field': 'finding_id'} and stray['error']['details']['finding_ids'] == [4242]
    assert changed['title'] == 'Business impact' and changed['body'] == 'Real impact.' and changed['included'] is False

    call(client, 'DELETE', f'{url}/sections/{first["id"]}', expect=204)

    after = get_report(client, vault['id'], report['id'])

    assert [section['position'] for section in after['sections']] == list(range(len(after['sections'])))
    assert first['id'] not in [section['id'] for section in after['sections']]


def test_reorder_needs_every_section_once(client: TestClient, vault: dict) -> None:
    """
    The new order must name every section exactly once.
    """

    report = create_report(client, vault['id'], template='executive')
    url = report_url(vault['id'], report['id'])
    ids = [section['id'] for section in report['sections']]

    reordered = call(client, 'PUT', f'{url}/sections/order', section_ids=list(reversed(ids)))
    partial = call(client, 'PUT', f'{url}/sections/order', expect=422, section_ids=ids[:-1])
    foreign = call(client, 'PUT', f'{url}/sections/order', expect=422, section_ids=[*ids, 99999])

    assert [section['id'] for section in reordered['sections']] == list(reversed(ids))
    assert partial['error']['details']['missing'] == [ids[-1]] and foreign['error']['details']['unknown'] == [99999]


def test_finding_sections_read_live_until_a_snapshot_freezes_them(client: TestClient, vault: dict) -> None:
    """
    A change to a finding shows in the next read and preview of every
    report that includes it; a snapshot keeps the version it rendered.
    """

    data = engagement(client, vault)
    report = create_report(client, vault['id'], finding_ids=[data['high']['id']])
    url = report_url(vault['id'], report['id'])

    snapshot = call(client, 'POST', f'{url}/snapshots', expect=201, label='before triage')

    call(client, 'PATCH', f'{vault_url(vault["id"])}/findings/{data["high"]["id"]}', title='Stored XSS (admin panel)', severity='critical')

    live = sections_of(get_report(client, vault['id'], report['id']), 'finding')[0]
    preview = call(client, 'GET', f'{url}/render')['content']
    frozen = call(client, 'GET', f'{url}/snapshots/{snapshot["id"]}')['markdown']

    assert live['finding']['title'] == 'Stored XSS (admin panel)' and live['finding']['severity'] == 'critical'
    assert '**1 finding:** 1 critical.' in preview and 'Stored XSS (admin panel)' in preview
    assert '**1 finding:** 1 high.' in frozen and 'Stored XSS (admin panel)' not in frozen and 'snapshot: 1' in frozen


def test_refresh_takes_the_title_and_new_evidence(client: TestClient, vault: dict) -> None:
    """
    Refresh retitles a finding section after its finding and adds
    requests newly referenced by notes about it; only finding sections
    can be refreshed.
    """

    data = engagement(client, vault)
    report = create_report(client, vault['id'], finding_ids=[data['high']['id']], auto_evidence=False)
    url = report_url(vault['id'], report['id'])
    section = sections_of(report, 'finding')[0]

    call(client, 'PATCH', f'{vault_url(vault["id"])}/findings/{data["high"]["id"]}', title='Stored XSS, renamed')
    patch_note(client, vault['id'], data['note']['id'], body=f'[[finding:{data["high"]["id"]}]] via [[flow:{data["flows"][1]}]] and [[flow:{data["flows"][0]}]]')

    refreshed = call(client, 'POST', f'{url}/sections/{section["id"]}/refresh')
    other = call(client, 'POST', f'{url}/sections/{report["sections"][0]["id"]}/refresh', expect=422)

    assert refreshed['title'] == 'Stored XSS, renamed' and sorted(refreshed['evidence_flow_ids']) == sorted(data['flows'])
    assert other['error']['details'] == {'field': 'section_id'}


def test_deleted_objects_read_as_missing(client: TestClient, vault: dict) -> None:
    """
    Deleting a finding or note never touches a report: the section
    reads its finding as missing and the reference as gone.
    """

    data = engagement(client, vault)
    report = create_report(client, vault['id'], finding_ids=[data['high']['id']], note_ids=[data['note']['id']])
    url = report_url(vault['id'], report['id'])
    summary = report['sections'][0]

    call(client, 'PATCH', f'{url}/sections/{summary["id"]}', body=f'See [[note:{data["note"]["id"]}]].')
    call(client, 'DELETE', f'{vault_url(vault["id"])}/findings/{data["high"]["id"]}', expect=204)
    call(client, 'DELETE', f'{vault_url(vault["id"])}/notes/{data["note"]["id"]}', expect=204)

    after = get_report(client, vault['id'], report['id'])
    preview = call(client, 'GET', f'{url}/render')['content']

    assert sections_of(after, 'finding')[0]['finding'] == {'id': data['high']['id'], 'exists': False, 'title': '', 'severity': 'info', 'status': 'new', 'cvss_score': None}
    assert after['sections'][0]['links'][0]['exists'] is False
    assert 'no longer exists' in preview and '(removed note)' in preview
