"""
Helpers shared by the report tests: a small engagement (target,
findings, captured requests and a note linking them) and report calls
over the REST API.
"""

from typing import Any, Dict, List

from fastapi.testclient import TestClient

from tests.annotations_support import seed_flows, target, workspace_url
from tests.notes_support import create as create_note


def reports_url() -> str:
    """
    The report routes of a workspace.
    """

    return f'{workspace_url()}/reports'


def report_url(report_id: int) -> str:
    """
    One report's routes.
    """

    return f'{reports_url()}/{report_id}'


def create_report(client: TestClient, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Create a report.
    """

    response = client.post(reports_url(), json=fields)

    assert response.status_code == status, response.text

    return response.json()


def get_report(client: TestClient, report_id: int, status: int = 200) -> Dict[str, Any]:
    """
    Read one report.
    """

    response = client.get(report_url(report_id))

    assert response.status_code == status, response.text

    return response.json()


def call(client: TestClient, method: str, url: str, expect: int = 200, **json: Any) -> Any:
    """
    Send a request that must answer `expect`; the JSON body, or None.
    """

    response = client.request(method, url, json=json if json else None)

    assert response.status_code == expect, response.text

    return response.json() if response.content else None


def finding(client: TestClient, target_id: int, **fields: Any) -> Dict[str, Any]:
    """
    Record a finding with the given fields; `status` is set by triage.
    """

    status = fields.pop('status', None)
    response = client.post(f'{workspace_url()}/findings', json={'target_id': target_id, 'title': 'Finding', **fields})

    assert response.status_code == 201, response.text

    created = response.json()

    if status:
        created = call(client, 'PATCH', f'{workspace_url()}/findings/{created["id"]}', expect=200, status=status)

    return created


def engagement(client: TestClient, workspace: Dict[str, Any]) -> Dict[str, Any]:
    """
    A target with a validated high finding (PoC, CWE, CVSS), a new low
    finding, two captured requests and a note that references the high
    finding and the first request.

    Returns:
        {target, high, low, flows, note}.
    """

    owner = target(client, '127.0.0.1')

    high = finding(
        client, owner['id'],
        title        = 'Stored XSS in comments',
        severity     = 'high',
        status       = 'validated',
        description  = 'Comment bodies are rendered without encoding.',
        poc          = 'POST /comments HTTP/1.1\nHost: 127.0.0.1\n\nbody=<script>alert(1)</script>',
        remediation  = 'Encode output by context.',
        cwe_id       = 'CWE-79',
        cvss_score   = '8.1',
        affected_url = 'http://127.0.0.1/comments',
    )
    low = finding(client, owner['id'], title='Verbose server banner', severity='low')

    flows: List[int] = seed_flows(client, [
        {'method': 'POST', 'host': '127.0.0.1', 'scheme': 'http', 'port': 80, 'path': '/comments'},
        {'method': 'GET', 'host': '127.0.0.1', 'scheme': 'http', 'port': 80, 'path': '/'},
    ])

    note = create_note(client, title='XSS notes', body=f'Payload stored via [[flow:{flows[0]}]] for [[finding:{high["id"]}]].')

    return {'target': owner, 'high': high, 'low': low, 'flows': flows, 'note': note}


def sections_of(report: Dict[str, Any], kind: str) -> List[Dict[str, Any]]:
    """
    A report's sections of one kind, in order.
    """

    return [section for section in report['sections'] if section['kind'] == kind]


def move(client: TestClient, report_id: int, status: str, expect: int = 200, force: bool = False) -> Dict[str, Any]:
    """
    Change a report's status.
    """

    return call(client, 'POST', f'{report_url(report_id)}/status', expect=expect, status=status, force=force)


def complete_pentest(client: TestClient, workspace: Dict[str, Any], data: Dict[str, Any]) -> Dict[str, Any]:
    """
    A pentest report on the high finding with every required section
    written and every required detail filled in, so it validates.
    """

    report = create_report(
        client, template    = 'pentest',
        finding_ids = [data['high']['id']],
        meta        = {'client': 'ACME', 'tester': 'R. Researcher', 'start_date': '2026-11-01', 'end_date': '2026-11-14', 'version': '1.0'},
    )

    for section in report['sections']:
        if section['kind'] in ('summary', 'methodology', 'limitations', 'scope'):
            call(client, 'PATCH', f'{report_url(report["id"])}/sections/{section["id"]}', body=f'Written {section["kind"]}.')

    return get_report(client, report['id'])
