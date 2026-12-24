"""
Prometheus metrics: the text format with build, uptime, scan workers,
proxy, open findings by severity, webhook deliveries and unsealed audit
rows, totals only.
"""

from fastapi.testclient import TestClient

from tests.reports_support import finding, target


def test_metrics_are_prometheus_text_with_totals_only(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    finding(client, host['id'], title='Secret path /admin-7f3a', severity='high')

    response = client.get('/api/v1/system/metrics')
    text = response.text

    assert response.status_code == 200 and response.headers['content-type'].startswith('text/plain; version=0.0.4')
    assert '# TYPE phantom_uptime_seconds gauge' in text
    assert 'phantom_findings_open{severity="high"} 1' in text
    assert 'phantom_scan_workers{state="configured"}' in text
    assert 'phantom_proxy_running 0' in text or 'phantom_proxy_running 1' in text
    assert 'phantom_webhook_deliveries{status="failed"} 0' in text
    assert 'admin-7f3a' not in text and '127.0.0.1' not in text
