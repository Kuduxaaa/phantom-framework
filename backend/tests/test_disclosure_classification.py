"""Check report classification using completed observations only. No HTTP targets."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.engines.signature import SignatureEngine
from app.models import Finding, Signature
from app.services.reports.resolver import finding_data
from tests.annotations_support import target
from tests.test_scan_compare import stored_scan


@pytest.mark.parametrize(('check', 'expected'), [
    ('credentials-disclosure', 'Credentials or secrets in a response'),
    ('exposed-phpinfo', 'PHP diagnostics exposed'),
    ('exposed-apache-server-status', 'Apache server status exposed'),
    ('exposed-openapi-spec', 'API specification accessible'),
    ('exposed-spring-actuator', 'Spring Boot Actuator index accessible'),
    ('unknown-disclosure', 'Information disclosure'),
])
def test_disclosure_classification_depends_on_the_evidence(check: str, expected: str):
    definition = {'id': check, 'name': 'Original check', 'metadata': {'cwe_id': 'CWE-200', 'limitations': 'Review access.'}}
    match = {'url': 'https://fixture.invalid/sample', 'method': 'GET', 'status_code': 200}
    report = SignatureEngine._finding({'definition': definition, 'builtin': True}, [match])
    assert report.title == f'{expected}: GET /sample'
    assert report.evidence['limitations'] == 'Review access.'
    assert report.evidence['signature_id'] == check
    assert report.cwe_id == 'CWE-200'
    if check != 'credentials-disclosure':
        assert 'password or token' not in report.description
        assert 'replace it with a new one' not in report.remediation

    custom = SignatureEngine._finding({'definition': definition, 'builtin': False}, [match])
    assert custom.title == 'Original check'
    assert 'replace it with a new one' not in custom.remediation


def test_legacy_scan_wording_is_corrected_without_rewriting_evidence(client: TestClient, workspace: dict):
    target_id = target(client, '127.0.0.1')['id']
    url = 'http://127.0.0.1/sample'
    original = 'Credentials or secrets in a response: GET /sample'
    corrected = 'PHP diagnostics exposed: GET /sample'
    scan_id = stored_scan(client, target_id, [{'title': original, 'url': url, 'severity': 'medium'}])
    evidence = {
        'signature_id': 'exposed-phpinfo', 'signature': 'Exposed phpinfo() Page',
        'matches': [{'method': 'GET', 'url': url, 'status_code': 200}],
    }

    async def save():
        async with client.app.state.container.session_factory() as session:
            signature = (await session.execute(select(Signature).where(Signature.signature_id == 'exposed-phpinfo'))).scalar_one()
            row = Finding(
                title=original, cwe_id='CWE-200', affected_url=url, target_id=target_id, scan_id=scan_id,
                source='scan', signature_id=signature.id, evidence=evidence,
                description='The response contains text that looks like a key, password or token. Anyone who can load the address can read it.',
                remediation='Remove the secret from the response, replace it with a new one, and check where the old one was used.',
            )
            session.add(row)
            await session.commit()
            return row.id

    finding_id = client.portal.call(save)
    route = f'/api/v1/findings/{finding_id}'
    item = client.get(route).json()
    assert item['title'] == corrected
    assert 'PHP' in item['description'] and 'diagnostic' in item['remediation']
    assert item['evidence'] == evidence
    assert client.get(f'/api/v1/scans/{scan_id}/compare').json()['new'][0]['title'] == corrected
    exported = client.get('/api/v1/findings/export', params={'format': 'json'}).json()
    assert corrected in str(exported) and original not in str(exported)

    async def verify_raw_record():
        async with client.app.state.container.session_factory() as session:
            row = await session.get(Finding, finding_id)
            await session.refresh(row, ['target'])
            assert row.title == original and row.evidence == evidence
            assert finding_data(row.id, row).title == corrected
            row.source = 'manual'
            assert finding_data(row.id, row).title == original

    client.portal.call(verify_raw_record)
    edits = {'title': 'Reviewed internally', 'description': 'Reviewer notes', 'remediation': 'Approved exception'}
    changed = client.patch(route, json=edits)
    assert changed.is_success
    assert {key: changed.json()[key] for key in edits} == edits
