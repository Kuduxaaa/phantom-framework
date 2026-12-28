"""
The executive summary of a workspace: open risk by severity with a weighted
score, overdue and accepted findings, the twelve-week trend, remediation
progress, coverage and scope, and its Markdown export.
"""

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Optional

from fastapi.testclient import TestClient

from app.services.executive_summary import ExecutiveSummaryService
from tests.annotations_support import workspace_url
from tests.notes_support import run_sql
from tests.reports_support import call, finding, target


@dataclass
class FindingStub:
    id:         int
    created_at: Optional[datetime]


def test_trend_buckets_by_a_utc_today_not_a_locally_ahead_one() -> None:
    """
    `today` must be a UTC date (`trend`'s own docstring): a finding made
    moments ago has a `created_at` close to UTC now, so a `today` from a
    zone that runs ahead of UTC can already be Monday while UTC is still
    Sunday of the week before, putting the finding a week off from the
    server's own "this week". Caught live on a Phantom instance in
    UTC+4: `ExecutiveSummaryService.summary()` passed a local `today` to
    `trend()` while every finding's week came from `as_date()`, which is
    always UTC.
    """
    created = datetime(2026, 12, 27, 23, 0, tzinfo=timezone.utc)
    finding = FindingStub(id=1, created_at=created)

    wrong = ExecutiveSummaryService.trend([finding], {}, date(2026, 12, 28))
    assert wrong[-1].opened == 0 and wrong[-2].opened == 1

    right = ExecutiveSummaryService.trend([finding], {}, date(2026, 12, 27))
    assert right[-1].opened == 1


def test_the_summary_counts_risk_progress_coverage_and_scope(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    critical = finding(client, host['id'], title='RCE', severity='critical')
    high = finding(client, host['id'], title='SQLi', severity='high')
    fixed = finding(client, host['id'], title='XSS', severity='medium')
    finding(client, host['id'], title='Not real', severity='high', status='false_positive')

    base = f'{workspace_url()}/findings'
    call(client, 'PATCH', f'{base}/{high["id"]}', status='validated', remediation_due=(date.today() - timedelta(days=2)).isoformat())
    call(client, 'POST', f'{base}/{critical["id"]}/risk-acceptance', reason='Isolated until the migration next month.', approved_by='CTO', until=(date.today() + timedelta(days=30)).isoformat())
    call(client, 'PATCH', f'{base}/{fixed["id"]}', status='resolved')
    run_sql(client, 'UPDATE targets SET last_scanned_at = :at WHERE id = :id', at=date.today() - timedelta(days=3), id=host['id'])

    before = client.get(f'{workspace_url()}/workspace/executive-summary').json()['scope']
    call(client, 'POST', '/api/v1/scope/entries', expect=201, value='http://127.0.0.1/admin', effect='exclude')
    call(client, 'POST', '/api/v1/scope/entries', expect=201, value='http://app.test/shop', effect='include')
    call(client, 'POST', '/api/v1/scope/entries', expect=409, value='http://app.test/shop', effect='include')

    summary = client.get(f'{workspace_url()}/workspace/executive-summary').json()

    assert summary['risk']['open'] == {'critical': 1, 'high': 1, 'medium': 0, 'low': 0, 'info': 0}
    assert summary['risk']['score'] == 16 and summary['risk']['overdue'] == 1 and summary['risk']['accepted'] == 1
    assert summary['remediation'] == {'resolved': 1, 'open': 2, 'percent': 33.3, 'median_days': 0.0}
    assert summary['coverage']['targets'] == 1 and summary['coverage']['tested_recent'] == 1 and summary['coverage']['never_tested'] == 0
    assert len(summary['trend']) == 12 and summary['trend'][-1]['opened'] == 3 and summary['trend'][-1]['resolved'] == 1
    assert summary['scope'] == {'included': before['included'] + 1, 'excluded': before['excluded'] + 1}


def test_the_markdown_export_is_a_status_document(client: TestClient, workspace: dict) -> None:
    response = client.get(f'{workspace_url()}/workspace/executive-summary/export')

    assert response.status_code == 200 and response.headers['content-type'].startswith('text/markdown')
    assert response.text.startswith(f'# Executive summary: {workspace["name"]}')
    assert '## Risk' in response.text and '| Week of | Opened | Resolved |' in response.text
    assert 'Median time to resolve: no resolved findings yet' in response.text
