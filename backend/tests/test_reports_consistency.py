"""
Report checks for text that contradicts the report itself: a finding
outside the scope it names, and a finding number it does not have.
"""

from app.core.reports.document import DocSection, FindingData, ReportDocument
from app.core.reports.validation import Issue, number_checks, scope_checks


def document(address: str, summary: str = '', scope: dict | None = None) -> ReportDocument:
    """
    A report with a summary and one finding.
    """

    return ReportDocument(
        title    = 'Report',
        template = 'pentest',
        status   = 'draft',
        sections = [
            DocSection(1, 'summary', 'Summary', body=summary),
            DocSection(2, 'finding', 'Finding', finding=FindingData(7, title='Open door', affected_url=address)),
        ],
        scope    = scope if scope is not None else {'in': ['127.0.0.1:8198'], 'out': []},
    )


def codes(check, report: ReportDocument) -> list[str]:
    """
    Codes one check finds.
    """

    issues: list[Issue] = []

    check(report, issues)

    return [issue.code for issue in issues]


def test_a_finding_outside_the_named_scope_is_pointed_out() -> None:
    assert codes(scope_checks, document('http://127.0.0.1:8199/other')) == ['outside_scope']
    assert codes(scope_checks, document('http://127.0.0.1:8198/product')) == []
    assert codes(scope_checks, document('/product')) == []
    assert codes(scope_checks, document('http://elsewhere.test/', scope={})) == []


def test_a_number_no_finding_has_is_pointed_out() -> None:
    assert codes(number_checks, document('/', 'Start with F-01, then F-99.')) == ['unknown_number']
    assert codes(number_checks, document('/', 'Start with F-01. PDF-99 is a file.')) == []
