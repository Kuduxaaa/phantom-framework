"""
Report API tests: templates, generation from chosen findings and notes,
evidence discovery, details and branding, list, delete, events and
limits.
"""

import pytest

from fastapi.testclient import TestClient

from app.core.reports import limits
from tests.annotations_support import target
from tests.payloads_support import events
from tests.reports_support import call, create_report, engagement, finding, get_report, report_url, reports_url, sections_of


def test_templates_list_every_template_with_required_sections(client: TestClient, workspace: dict) -> None:
    """
    The four built-in templates come with their sections; bug bounty and
    pentest mark what must be written.
    """

    templates = {item['name']: item for item in call(client, 'GET', f'{reports_url()}/templates')}
    pentest = [(item['kind'], item['required']) for item in templates['pentest']['sections']]

    assert list(templates) == ['bug_bounty', 'pentest', 'executive', 'custom']
    assert ('summary', True) in pentest and ('scope', True) in pentest and ('methodology', True) in pentest
    assert ('limitations', True) in pentest and ('appendix', False) in pentest and ('retest', False) in pentest
    assert templates['bug_bounty']['required_meta'] == ['program', 'version']
    assert 'attacker' in templates['bug_bounty']['finding_hint'] and templates['bug_bounty']['sections'][0]['body'] == ''
    assert 'triager' in templates['bug_bounty']['sections'][0]['hint']
    assert templates['executive']['audience'] == 'executive'


def test_create_from_template_builds_sections_from_chosen_findings(client: TestClient, workspace: dict) -> None:
    """
    A pentest report on two findings: template sections in order, one
    finding section each, most severe first, after the overview; the
    scope comes from the workspace; a chosen note is embedded before the
    appendix; version defaults to 1.0.
    """

    data = engagement(client, workspace)
    report = create_report(
        client, template    = 'pentest',
        finding_ids = [data['low']['id'], data['high']['id']],
        note_ids    = [data['note']['id']],
        branding    = {'org_name': 'Kuro Security', 'accent_color': '#224466', 'footer': 'Confidential'},
        meta        = {'client': 'ACME'},
    )
    kinds = [section['kind'] for section in report['sections']]
    findings = sections_of(report, 'finding')
    scope = sections_of(report, 'scope')[0]

    assert report['title'] == 'Penetration test report' and report['status'] == 'draft' and report['actor'] == 'user'
    assert kinds == ['summary', 'scope', 'methodology', 'findings', 'finding', 'finding', 'limitations', 'remediation', 'retest', 'custom', 'appendix']
    assert [section['finding_id'] for section in findings] == [data['high']['id'], data['low']['id']]
    assert findings[0]['title'] == 'Stored XSS in comments' and findings[0]['finding']['severity'] == 'high'
    assert findings[0]['finding']['confidence'] == 'firm'
    assert '**In scope**\n\n- `127.0.0.1`' in scope['body']
    assert sections_of(report, 'custom')[0]['note_id'] == data['note']['id'] and sections_of(report, 'custom')[0]['title'] == 'XSS notes'
    assert sections_of(report, 'retest')[0]['included'] is False
    assert (report['meta']['client'], report['meta']['version'], report['meta']['tester']) == ('ACME', '1.0', None) and report['branding']['accent_color'] == '#224466'
    assert report['finding_count'] == 2 and report['section_count'] == 11 and report['locked'] is False


def test_a_tentative_findings_confidence_is_carried_live(client: TestClient, workspace: dict) -> None:
    """
    A finding recorded as tentative (a suspected lead, not yet proven)
    keeps that confidence in its report section's live finding state.
    """

    owner = target(client, '127.0.0.1')
    lead = finding(client, owner['id'], title='Outdated jQuery', severity='low', confidence='tentative')
    report = create_report(client, template='pentest', finding_ids=[lead['id']])

    assert sections_of(report, 'finding')[0]['finding']['confidence'] == 'tentative'


def test_evidence_is_chosen_or_discovered_from_notes(client: TestClient, workspace: dict) -> None:
    """
    With auto evidence a finding lists the requests that notes about it
    reference, after the chosen ones; without, only the chosen ones.
    """

    data = engagement(client, workspace)
    high, flows = data['high']['id'], data['flows']

    auto = create_report(client, template='bug_bounty', finding_ids=[high], evidence=[{'finding_id': high, 'flow_ids': [flows[1]]}])
    manual = create_report(client, finding_ids=[high], auto_evidence=False, evidence=[{'finding_id': high, 'flow_ids': [flows[1]]}])
    none = create_report(client, finding_ids=[high], auto_evidence=False)

    assert sections_of(auto, 'finding')[0]['evidence_flow_ids'] == [flows[1], flows[0]]
    assert sections_of(manual, 'finding')[0]['evidence_flow_ids'] == [flows[1]]
    assert sections_of(none, 'finding')[0]['evidence_flow_ids'] == []


def test_unknown_objects_are_refused_and_nothing_is_stored(client: TestClient, workspace: dict) -> None:
    """
    A finding, request or note not in the workspace, or evidence for a
    finding not chosen, is refused with the ids named.
    """

    data = engagement(client, workspace)
    high = data['high']['id']

    bad_finding = create_report(client, status=422, finding_ids=[high, 9999])
    bad_flow = create_report(client, status=422, finding_ids=[high], evidence=[{'finding_id': high, 'flow_ids': [9999]}])
    bad_note = create_report(client, status=422, note_ids=[9999])
    stray = create_report(client, status=422, finding_ids=[high], evidence=[{'finding_id': data['low']['id'], 'flow_ids': []}])

    assert bad_finding['error']['details'] == {'field': 'finding_ids', 'finding_ids': [9999]}
    assert bad_flow['error']['details']['flow_ids'] == [9999] and bad_note['error']['details']['note_ids'] == [9999]
    assert stray['error']['details']['field'] == 'evidence'
    assert call(client, 'GET', reports_url()) == []


def test_update_details_branding_and_list(client: TestClient, workspace: dict) -> None:
    """
    PATCH changes only the keys sent; null clears a key; an invalid
    colour is refused. The list shows summaries newest change first.
    """

    first = create_report(client, title='First', meta={'client': 'ACME', 'tester': 'Rae'})
    second = create_report(client, title='Second')
    url = report_url(first['id'])

    changed = call(client, 'PATCH', url, title='First, revised', meta={'tester': None, 'program': 'VDP'}, branding={'org_name': 'Kuro'})
    bad = call(client, 'PATCH', url, expect=422, branding={'accent_color': 'red;}body{display:none'})
    listed = call(client, 'GET', reports_url())

    meta = {key: value for key, value in changed['meta'].items() if value is not None}
    stored = get_report(client, first['id'])['branding']

    assert changed['title'] == 'First, revised' and meta == {'client': 'ACME', 'program': 'VDP', 'version': '1.0'}
    assert changed['branding']['org_name'] == 'Kuro' and bad['error']['details']['errors'][0]['loc'][-1] == 'accent_color' and stored['accent_color'] is None
    assert [item['id'] for item in listed] == [first['id'], second['id']] and 'sections' not in listed[0]


def test_delete_cascades_and_events_carry_no_text(client: TestClient, workspace: dict) -> None:
    """
    `report.updated` carries the summary only, never section text;
    `report.deleted` the ids. Deleting removes sections and comments.
    """

    subscription = client.app.state.container.bus.subscribe()

    report = create_report(client, template='custom')
    section = report['sections'][0]
    url = report_url(report['id'])

    call(client, 'PATCH', f'{url}/sections/{section["id"]}', body='secret draft words')
    call(client, 'POST', f'{url}/comments', expect=201, body='reviewer words')
    call(client, 'DELETE', url, expect=204)

    seen = [event for event in events(client, subscription) if event['type'].startswith('report.')]
    subscription.close()

    assert [(event['type'], event['data'].get('action')) for event in seen] == [
        ('report.updated', 'created'),
        ('report.updated', 'section_updated'),
        ('report.updated', 'comment_created'),
        ('report.deleted', None),
    ]
    assert seen[-1]['data'] == {'id': report['id']}
    assert 'secret draft words' not in str(seen) and 'reviewer words' not in str(seen) and 'sections' not in seen[0]['data']['report']
    assert get_report(client, report['id'], status=404)['error']['code'] == 'not_found'


def test_limits_are_enforced(client: TestClient, workspace: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A body over 256 KiB, a workspace past its report bound and a report past
    its section bound are refused.
    """

    report = create_report(client)
    url = report_url(report['id'])
    section = report['sections'][0]

    big = call(client, 'PATCH', f'{url}/sections/{section["id"]}', expect=422, body='é' * (limits.MAX_SECTION_BODY_BYTES // 2 + 1))

    monkeypatch.setattr('app.services.reports.report_service.MAX_REPORTS_PER_WORKSPACE', 1)
    full = create_report(client, status=422)

    monkeypatch.setattr('app.services.reports.section_service.MAX_SECTIONS_PER_REPORT', 2)
    crowded = call(client, 'POST', f'{url}/sections', expect=422, kind='custom')

    assert big['error']['details']['limit'] == limits.MAX_SECTION_BODY_BYTES
    assert full['error']['details'] == {'limit': 1} and crowded['error']['details'] == {'limit': 2}
    assert get_report(client, report['id'])['sections'][0]['body'] == ''
