"""
An agent's finding never carries a severity that contradicts its own CVSS
vector. The agent computes the vector, so the severity follows the vector's
band whatever severity (or rationale) the agent also sends, at creation and
when a vector is set on update. A human keeps the deliberate, explained
override instead (test_finding_scoring).
"""

from fastapi.testclient import TestClient

from tests.test_mcp import tool


XSS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'

READ = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'


def test_agent_finding_severity_follows_its_cvss_vector(client: TestClient, workspace: dict) -> None:
    target = tool(client, 'target_create', identifier='http://127.0.0.1:8000/')

    finding = tool(
        client, 'finding_create',
        target_id          = target['id'],
        title              = 'SQL injection',
        severity           = 'critical',
        severity_rationale = 'Dumped the users table.',
        cvss_vector        = XSS,
        affected_url       = 'http://127.0.0.1/product?id=1',
    )

    assert finding['cvss_score'] == '6.1'
    assert finding['severity'] == 'medium'

    updated = tool(
        client, 'finding_update',
        finding_id  = finding['id'],
        severity    = 'low',
        cvss_vector = READ,
    )

    assert updated['cvss_score'] == '7.5'
    assert updated['severity'] == 'high'
