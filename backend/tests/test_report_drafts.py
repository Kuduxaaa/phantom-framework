"""
Platform report drafts: prepared from the finding, checked against the
program's latest scope and state, for evidence, steps, impact, severity
and credentials in the text; the Markdown lists the evidence; the
submission page is the program's; handing off needs a confirmation, is
the user's, and does not claim acceptance.
"""

from fastapi.testclient import TestClient

from app.repositories.proxy_flow import ProxyFlowRepository
from tests.agent_support import bearer, default_token
from tests.test_bounty_authorization import linked


def failing(draft: dict) -> list:
    return [check['id'] for check in draft['checks'] if not check['ok'] and check['blocking']]


def test_a_draft_is_checked_previewed_and_handed_off(client: TestClient) -> None:
    linked(client)
    target = client.post('/api/v1/targets', json={'identifier': 'api.acme.test'}).json()
    finding = client.post('/api/v1/findings', json={
        'target_id': target['id'], 'title': 'IDOR on invoices', 'severity': 'high', 'cwe_id': 'CWE-639',
        'affected_url': 'https://api.acme.test/invoices/2', 'description': 'Invoices of other customers can be read.',
    }).json()
    url = f'/api/v1/findings/{finding["id"]}/report-draft'

    draft = client.get(url).json()

    assert draft['title'] == 'IDOR on invoices' and draft['severity'] == 'high' and draft['weakness'] == 'CWE-639'
    assert draft['program_name'] == 'Acme' and draft['submit_url'] == 'https://hackerone.com/acme/reports/new'
    assert sorted(failing(draft)) == ['evidence', 'impact', 'steps'] and draft['ready'] is False
    assert next(check for check in draft['checks'] if check['id'] == 'scope')['ok'] is True

    async def flow() -> int:
        async with client.app.state.container.session_factory() as session:
            ident = await ProxyFlowRepository(session).insert_one({
                'method': 'GET', 'scheme': 'https', 'host': 'api.acme.test', 'port': 443, 'path': '/invoices/2',
                'request_headers': [], 'response_headers': [], 'status_code': 200, 'response_body': b'{"invoice": 2}',
            })
            await session.commit()

            return ident

    flow_id = client.portal.call(flow)

    assert client.post(f'/api/v1/findings/{finding["id"]}/requests', json={'flow_id': flow_id}).status_code == 200

    leaky = client.patch(url, json={
        'steps': '1. Sign in as user A.\n2. Send GET /invoices/2 with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret-token-value',
        'impact': 'Any customer can read every other customer\'s invoices, including names and amounts.',
    }).json()

    assert failing(leaky) == ['secrets']

    clean = client.patch(url, json={'steps': '1. Sign in as user A.\n2. Send GET /invoices/2 with your own session.'}).json()

    assert clean['ready'] is True and failing(clean) == []
    assert '## Steps To Reproduce' in clean['markdown'] and '## Supporting Material/References' in clean['markdown']
    assert clean['markdown'].index('## Supporting Material/References') < clean['markdown'].index('## Impact')
    assert '- `GET https://api.acme.test/invoices/2` → 200' in clean['markdown']

    outside = client.patch(url, json={'asset': 'https://elsewhere.test/'}).json()

    assert failing(outside) == ['scope']

    client.patch(url, json={'asset': 'https://api.acme.test/invoices/2'})

    assert client.post(f'{url}/hand-off', json={}).status_code == 422
    assert client.post(f'{url}/hand-off', json={'confirm': True}, headers=bearer(default_token(client))).status_code == 403

    handed = client.post(f'{url}/hand-off', json={'confirm': True}).json()

    assert handed['status'] == 'handed_off' and handed['handed_off_at'] and handed['external_report_id'] is None


def test_a_workspace_without_a_program_still_gets_a_draft(client: TestClient, workspace: dict) -> None:
    target = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'}).json()
    finding = client.post('/api/v1/findings', json={'target_id': target['id'], 'title': 'Open redirect'}).json()
    draft = client.get(f'/api/v1/findings/{finding["id"]}/report-draft').json()

    program = next(check for check in draft['checks'] if check['id'] == 'program')

    assert program['ok'] is False and program['blocking'] is False and draft['submit_url'] is None and draft['asset'] == '127.0.0.1'
