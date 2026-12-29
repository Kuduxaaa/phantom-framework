"""
What a research brief tells about the target (`app.core.research.surface`),
and that the benchmark of briefs keeps its numbers.
"""

import asyncio

from types import SimpleNamespace

import pytest

from app.bench.briefing import overview, run_briefs
from app.core.research import surface
from app.core.research.standing import findings_text, standing
from app.models import FindingStatus, Severity


def test_a_brief_tells_what_belongs_to_the_address_and_nothing_else() -> None:
    data = asyncio.run(run_briefs()).to_json()

    assert (data['recall'], data['precision'], data['denied']) == (1.0, 1.0, 0), data['cases']


def test_many_records_of_one_route_do_not_hide_the_others() -> None:
    inputs, forms, routes = asyncio.run(overview())

    assert inputs == forms == routes


@pytest.mark.parametrize('place, wanted, far', [
    ('/orders/7', 'http://app.test/orders/7', 0),
    ('/orders/', '/orders', 0),
    ('/orders/{{payload}}', '/orders/7', 1),
    ('/orders/8', '/orders/7', 1),
    ('/orders/7/lines', '/orders/7', 2),
    ('/orders', '/orders/7', 2),
    ('/orders/7/lines/2', '/orders/7', None),
    ('/', '/orders', None),
    ('/users', '/user', None),
    ('/v1/users', '/v2/users', None),
])
def test_how_far_a_find_is(place: str, wanted: str, far: int) -> None:
    assert surface.distance(place, wanted) == far


def test_a_list_says_what_it_leaves_out() -> None:
    rows = [{'method': 'GET', 'path': '/a', 'parameter': f'p{number}', 'value': number} for number in range(14)]

    assert surface.section(surface.VALUES, rows, '/a').endswith('- and 4 more for this address')
    assert surface.section(surface.VALUES, rows, '/b').endswith('- none for this address; the scan found 14 elsewhere')
    assert surface.section(surface.VALUES, [], '/b').endswith('- none')
    assert surface.section(surface.VALUES, rows, most=5).endswith('- and 9 more')


def test_the_files_of_the_address_are_told() -> None:
    told = surface.section(surface.FILES, ['http://app.test/a/report.pdf', 'http://app.test/b/other.pdf'], 'http://app.test/a/report.pdf')

    assert told.startswith('Files the crawler noted') and 'report.pdf' in told and 'other.pdf' not in told


def test_credentials_stay_masked() -> None:
    row = {'method': 'POST', 'path': '/login', 'parameter': 'password', 'value': 'x'}
    token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnbmF0dXJlLW9mLXRoZS10b2tlbg'

    assert token not in surface.section(surface.VALUES, [{**row, 'value': f'Bearer {token}'}], '/login')


def finding(number: int, status: FindingStatus = FindingStatus.NEW, confidence: str = 'firm', severity: Severity = Severity.HIGH, url: str = 'http://app.test/a') -> SimpleNamespace:
    return SimpleNamespace(id=number, title=f'Issue {number}', status=status, confidence=confidence, severity=severity, affected_url=url)


def test_a_finding_is_called_what_it_is() -> None:
    assert [standing(row, {1, 2, 7}) for row in (
        finding(1), finding(2, confidence='tentative'), finding(3), finding(4, confidence='tentative'), finding(5, FindingStatus.SUSPECTED), finding(6, FindingStatus.VALIDATED),
        finding(7, FindingStatus.FALSE_POSITIVE), finding(8, FindingStatus.RESOLVED),
    )] == ['proven', 'proven, with something left open', 'detected', 'lead', 'lead', 'validated', 'dismissed', 'marked fixed']


def test_the_nearest_and_the_worst_findings_come_first() -> None:
    rows = [finding(1, severity=Severity.INFO), finding(2, severity=Severity.CRITICAL), finding(3, severity=Severity.LOW, url='http://app.test/b/7'), finding(4, FindingStatus.FALSE_POSITIVE, severity=Severity.CRITICAL)]

    assert [line.split()[2] for line in findings_text(rows, (), 9).splitlines()] == ['2', '3', '1', '4']
    assert findings_text(rows, (), 1, 'http://app.test/b/8').splitlines() == ['- finding 3 [detected]: Issue 3 (low) http://app.test/b/7', '- and 3 more; finding_list has them']
