"""
Report validation and export tests: required sections, metadata,
broken references and evidence, credentials found, blocking errors and
force, the export redaction policy, HTML headers and snapshot exports.
"""

import io

from docx import Document
from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, workspace_url
from tests.notes_support import JWT
from tests.reports_support import call, complete_pentest, create_report, engagement, report_url, sections_of
from tests.test_mcp_redaction import set_policy


def codes(result: dict, level: str) -> set:
    """
    The issue codes of one level.
    """

    return {item['code'] for item in result[level]}


def test_a_complete_report_validates_clean(client: TestClient, workspace: dict) -> None:
    """
    A pentest report with every required section and detail written has
    nothing to report; one still holding the template's text says so.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    result = call(client, 'GET', f'{report_url(report["id"])}/validate')
    fresh = create_report(client, template='pentest', finding_ids=[data['high']['id']])
    untouched = call(client, 'GET', f'{report_url(fresh["id"])}/validate')

    assert result['ok'] is True and result['errors'] == []
    assert 'starter_text' not in codes(result, 'warnings') and 'starter_text' in codes(untouched, 'warnings')


def test_validation_names_missing_sections_metadata_and_findings(client: TestClient, workspace: dict) -> None:
    """
    Missing, excluded and empty required sections, missing details,
    rejected and unvalidated findings and missing evidence are named
    with their sections.
    """

    data = engagement(client, workspace)
    report = create_report(client, template='pentest', finding_ids=[data['high']['id'], data['low']['id']])
    url = report_url(report['id'])
    summary, scope, methodology = report['sections'][:3]

    call(client, 'PATCH', f'{url}/sections/{summary["id"]}', body='   ')
    call(client, 'PATCH', f'{url}/sections/{scope["id"]}', included=False)
    call(client, 'DELETE', f'{url}/sections/{methodology["id"]}', expect=204)
    call(client, 'PATCH', f'{workspace_url()}/findings/{data["low"]["id"]}', status='false_positive')

    result = call(client, 'GET', f'{url}/validate')
    errors = {item['code']: item for item in result['errors']}

    assert result['ok'] is False
    assert {'empty_section', 'excluded_section', 'missing_section', 'missing_metadata', 'rejected_finding'} <= set(errors)
    assert errors['empty_section']['section_id'] == summary['id'] and errors['excluded_section']['section_id'] == scope['id']
    assert errors['missing_metadata']['details']['fields'] == ['client', 'tester', 'start_date', 'end_date']

    call(client, 'PATCH', f'{workspace_url()}/findings/{data["low"]["id"]}', status='triaging')

    assert 'unvalidated_finding' in codes(call(client, 'GET', f'{url}/validate'), 'warnings')


def test_broken_references_and_evidence_are_errors(client: TestClient, workspace: dict) -> None:
    """
    A reference to a deleted object, a deleted evidence request and a
    deleted finding block export.
    """

    data = engagement(client, workspace)
    report = create_report(client, finding_ids=[data['high']['id']])
    url = report_url(report['id'])
    finding = sections_of(report, 'finding')[0]

    call(client, 'PATCH', f'{url}/sections/{report["sections"][0]["id"]}', body='See [[flow:424242|the replay]] and [[target:999]].')
    client.post(f'{workspace_url()}/flows/delete', json={'ids': [data['flows'][0]]})

    result = call(client, 'GET', f'{url}/validate')
    broken = [item['details']['reference'] for item in result['errors'] if item['code'] == 'broken_reference']

    assert broken == ['flow:424242', 'target:999']
    assert any(item['code'] == 'missing_evidence' and item['section_id'] == finding['id'] for item in result['errors'])

    call(client, 'DELETE', f'{workspace_url()}/findings/{data["high"]["id"]}', expect=204)

    assert 'missing_finding' in codes(call(client, 'GET', f'{url}/validate'), 'errors')


def test_secrets_are_counted_and_block_only_when_exports_reveal(client: TestClient, workspace: dict) -> None:
    """
    Credentials in the rendered text are counted per section: a warning
    under the redact policy, an error when exports keep them.
    """

    report = create_report(client)
    url = report_url(report['id'])
    summary = report['sections'][0]

    call(client, 'PATCH', f'{url}/sections/{summary["id"]}', body=f'Replay with\n\nAuthorization: Bearer {JWT}\n')

    warned = [item for item in call(client, 'GET', f'{url}/validate')['warnings'] if item['code'] == 'secrets'][0]

    assert warned['details']['count'] == 1 and warned['details']['sections'][0]['section_id'] == summary['id']
    assert JWT not in str(warned)

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': False}, export={'mode': 'reveal'})

    assert 'secrets' in codes(call(client, 'GET', f'{url}/validate'), 'errors')


def test_export_refuses_blocking_errors_unless_forced(client: TestClient, workspace: dict) -> None:
    """
    Export answers 409 with the errors, and downloads with force.
    """

    report = create_report(client, template='bug_bounty')
    url = f'{report_url(report["id"])}/export'

    refused = client.get(url)
    forced = client.get(url, params={'force': True})

    assert refused.status_code == 409 and 'no_findings' in {item['code'] for item in refused.json()['error']['details']['errors']}
    assert forced.status_code == 200 and forced.headers['content-type'].startswith('text/markdown')
    assert 'filename="vulnerability-report.md"' in forced.headers['content-disposition']
    assert forced.text.startswith('---\ntitle: "Vulnerability report"\ntemplate: bug_bounty\nstatus: draft\n')


def test_export_policy_redacts_by_default_asks_or_reveals(client: TestClient, workspace: dict) -> None:
    """
    redact masks credentials in Markdown and HTML and refuses reveal;
    reveal keeps them; ask needs a choice per export.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    url = report_url(report['id'])

    call(client, 'PATCH', f'{url}/sections/{report["sections"][0]["id"]}', body=f'Token used: Authorization: Bearer {JWT}')

    markdown = client.get(f'{url}/export')
    html = client.get(f'{url}/export', params={'format': 'html'})

    assert markdown.status_code == 200 and JWT not in markdown.text and '••••' in markdown.text
    assert markdown.headers['x-phantom-redacted'] == 'true' and len(markdown.headers['x-phantom-checksum']) == 64
    assert JWT not in html.text and html.headers['content-type'].startswith('text/html')
    assert client.get(f'{url}/export', params={'reveal': True}).status_code == 403

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': False}, export={'mode': 'ask'})

    assert client.get(f'{url}/export').status_code == 409
    assert JWT in client.get(f'{url}/export', params={'reveal': True, 'force': True}).text

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': False}, export={'mode': 'reveal'})

    revealed = client.get(f'{url}/export', params={'force': True})

    assert JWT in revealed.text and revealed.headers['x-phantom-redacted'] == 'false'


def test_html_export_is_a_locked_down_page_and_snapshots_export(client: TestClient, workspace: dict) -> None:
    """
    The HTML download is a standalone page with a no-script CSP; an
    executive export keeps only the summary and tables; a snapshot
    exports from its frozen document.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    url = report_url(report['id'])

    html = client.get(f'{url}/export', params={'format': 'html'})
    executive = client.get(f'{url}/export', params={'view': 'executive'})
    snapshot = call(client, 'POST', f'{url}/snapshots', expect=201)

    call(client, 'PATCH', f'{workspace_url()}/findings/{data["high"]["id"]}', title='Renamed later')

    frozen = client.get(f'{url}/snapshots/{snapshot["id"]}/export')

    assert "default-src 'none'" in html.headers['content-security-policy'] and html.headers['x-content-type-options'] == 'nosniff'
    assert html.text.startswith('<!doctype html>') and '<script' not in html.text and 'break-before: page' in html.text
    assert 'Methodology' not in executive.text and '**1 finding:** 1 high.' in executive.text and 'penetration-test-report-executive.md' in executive.headers['content-disposition']
    assert frozen.status_code == 200 and 'Stored XSS in comments' in frozen.text and 'Renamed later' not in frozen.text
    assert 'snapshot: 1' in frozen.text and frozen.headers['x-phantom-redacted'] == 'true'


def test_json_evidence_is_masked_in_live_and_snapshot_print_input(client: TestClient, workspace: dict) -> None:
    data = engagement(client, workspace)
    headers = [['Content-Type', 'application/json']]
    complete = rb'{"name":"Report sample","p\u0061ssword":{"parts":["json-evidence-value",17]}}'
    long = b'{"password":["long-evidence-value"],"detail":"' + b'x' * 3500 + b'"}'
    flow_id = seed_flows(client, [{
        'method': 'POST',
        'request_headers': headers,
        'request_body': complete,
        'request_size': len(complete),
        'response_headers': headers,
        'response_body': long,
        'response_size': len(long),
    }])[0]
    report = create_report(client, finding_ids=[data['high']['id']])
    url = report_url(report['id'])
    finding = sections_of(report, 'finding')[0]
    call(client, 'PATCH', f'{url}/sections/{finding["id"]}', evidence_flow_ids=[flow_id])
    snapshot = call(client, 'POST', f'{url}/snapshots', expect=201)

    paths = [f'{url}/export', f'{url}/snapshots/{snapshot["id"]}/export']
    for path in paths:
        result = client.get(path, params={'format': 'html', 'force': True})
        assert result.status_code == 200, result.text
        assert result.headers['x-phantom-redacted'] == 'true'
        assert 'Report sample' in result.text
        assert 'json-evidence-value' not in result.text
        assert 'long-evidence-value' not in result.text
        assert 'JSON body omitted' in result.text

    preview = call(client, 'GET', f'{url}/render?format=html')['content']
    assert 'Report sample' in preview and 'json-evidence-value' not in preview
    assert 'long-evidence-value' not in preview
    set_policy(client, export={'mode': 'ask'})
    for path in paths:
        result = client.get(path, params={'format': 'html', 'force': True, 'reveal': True})
        assert result.status_code == 200, result.text
        assert 'json-evidence-value' in result.text and 'long-evidence-value' in result.text


def test_redacted_report_metadata_is_masked_in_filenames_and_documents(client: TestClient, workspace: dict) -> None:
    report = create_report(client, title='Q4 password=file-title-secret', meta={'version': 'token=report-version-secret'})
    url = report_url(report['id'])
    snapshot = call(client, 'POST', f'{url}/snapshots', expect=201)

    for path in (f'{url}/export', f'{url}/snapshots/{snapshot["id"]}/export'):
        html = client.get(path, params={'format': 'html', 'force': True})
        assert html.status_code == 200, html.text
        assert 'Q4' in html.text
        assert 'file-title-secret' not in html.text
        assert 'report-version-secret' not in html.text
        assert 'file-title-secret' not in html.headers['content-disposition']

        word = client.get(path, params={'format': 'docx', 'force': True})
        assert word.status_code == 200
        title = Document(io.BytesIO(word.content)).core_properties.title
        assert 'Q4' in title and 'file-title-secret' not in title
        assert 'file-title-secret' not in word.headers['content-disposition']
        if '/snapshots/' in path:
            assert title.endswith('-v1')
            assert '-v1.docx' in word.headers['content-disposition']

    set_policy(client, export={'mode': 'ask'})
    shown = client.get(f'{url}/export', params={'format': 'html', 'force': True, 'reveal': True})
    assert shown.status_code == 200
    assert 'file-title-secret' in shown.headers['content-disposition']
    assert 'file-title-secret' in shown.text and 'report-version-secret' in shown.text
