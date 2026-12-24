"""
Normal forms of finding fields: titles lose stray whitespace, CWE and
CVE ids take one spelling (others are refused), the source records how
a finding arrived (manual, agent, import, scan) and the confidence
defaults to firm, can change, and its changes are in the history.
"""

from fastapi.testclient import TestClient

from app.core.findings.normalize import normal_cve, normal_cwe
from tests.annotations_support import target, workspace_url
from tests.test_mcp import tool


def test_spellings() -> None:
    assert [normal_cwe(value) for value in ('79', 'cwe-079', 'CWE79', '', None)] == ['CWE-79', 'CWE-79', 'CWE-79', None, None]
    assert normal_cve(' cve-2024-1234 ') == 'CVE-2024-1234'

    for bad in ('XSS', 'CWE-abc'):
        try:
            normal_cwe(bad)
        except ValueError:
            continue

        raise AssertionError(bad)


def test_fields_take_normal_forms_and_record_their_source(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'

    made = client.post(base, json={'target_id': host['id'], 'title': '  Reflected   XSS ', 'cwe_id': 'cwe-79', 'cve_id': 'cve-2021-44228'}).json()

    assert (made['title'], made['cwe_id'], made['cve_id'], made['source'], made['confidence']) == ('Reflected XSS', 'CWE-79', 'CVE-2021-44228', 'manual', 'firm')
    assert client.post(base, json={'target_id': host['id'], 'title': 'x', 'cwe_id': 'XSS'}).status_code == 422
    assert client.post(base, json={'target_id': host['id'], 'title': 'x', 'cve_id': 'CVE-21-1'}).status_code == 422
    assert client.post(base, json={'target_id': host['id'], 'title': '   '}).status_code == 422

    by_agent = tool(client, 'finding_create', target_id=host['id'], title='Open redirect', confidence='tentative')

    assert (by_agent['source'], by_agent['confidence']) == ('agent', 'tentative')

    client.patch(f'{base}/{made["id"]}', json={'confidence': 'certain'})

    history = [(row['field'], row['before'], row['after']) for row in client.get(f'{base}/{made["id"]}/history').json()]

    assert history == [('confidence', 'firm', 'certain')]

    imported = client.post(f'{base}/import', json={'format': 'csv', 'content': 'title,target,confidence\nSQLi,127.0.0.1,tentative\n', 'dry_run': False}).json()

    assert imported['created'] == 1
    assert {row['title']: (row['source'], row['confidence']) for row in client.get(base).json()}['SQLi'] == ('import', 'tentative')
