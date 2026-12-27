"""
The scanner's own security-header check: it reads one response for missing
security headers and for cookies set without the Secure, HttpOnly or
SameSite flags, and reports each without sending a probe. A response that
sets the headers and flags is reported clean.
"""

import asyncio

from app.core.scanners.headers import assess
from app.engines.base import FindingReport, ScanContext
from app.engines.headers import HeadersEngine


def keys(issues: list) -> set:
    return {issue['key'] for issue in issues}


def test_a_bare_https_response_is_called_out() -> None:
    issues = assess('https://site.test/', {'Content-Type': 'text/html'}, ['sid=abc; Path=/'])

    assert {'hsts', 'csp', 'nosniff', 'clickjacking', 'cookie:sid'} <= keys(issues)

    cookie = next(issue for issue in issues if issue['key'] == 'cookie:sid')

    assert cookie['severity'] == 'medium' and cookie['evidence']['cookie']['missing'] == ['Secure', 'HttpOnly', 'SameSite']


def test_http_does_not_demand_hsts_or_secure() -> None:
    issues = assess('http://site.test/', {}, ['sid=abc; HttpOnly; SameSite=Lax'])

    assert 'hsts' not in keys(issues)
    assert 'cookie:sid' not in keys(issues)


def test_a_hardened_response_is_clean() -> None:
    headers = {
        'Strict-Transport-Security': 'max-age=63072000',
        'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
        'X-Content-Type-Options': 'nosniff',
    }

    assert assess('https://site.test/', headers, ['sid=abc; Secure; HttpOnly; SameSite=Strict']) == []


def test_a_frame_ancestors_policy_counts_as_a_frame_guard() -> None:
    headers = {'Content-Security-Policy': "frame-ancestors 'self'", 'X-Content-Type-Options': 'nosniff', 'Strict-Transport-Security': 'max-age=1'}

    assert 'clickjacking' not in keys(assess('https://site.test/', headers, []))


def test_an_ineffective_frame_options_value_is_still_called_out() -> None:
    for value in ('ALLOWALL', 'ALLOW-FROM https://trusted.test'):
        issues = assess('https://site.test/', {'Content-Type': 'text/html', 'X-Frame-Options': value}, [])

        assert 'clickjacking' in keys(issues)

    guarded = assess('https://site.test/', {'Content-Type': 'text/html', 'X-Frame-Options': 'SAMEORIGIN, SAMEORIGIN'}, [])

    assert 'clickjacking' not in keys(guarded)


class HeaderLab:
    """
    Answers the target with no security headers and a bare session cookie.
    """

    def __init__(self) -> None:
        self.sent: list = []

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        self.sent.append((method, url))

        return {
            'url': 'https://lab.test/home',
            'status_code': 200,
            'headers': {'Content-Type': 'text/html'},
            'set_cookies': ['session=xyz; Path=/'],
            'body': '<html></html>',
        }


def test_the_engine_reports_header_weaknesses_end_to_end() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    lab = HeaderLab()
    context = ScanContext(scan_id=1, base_url='https://lab.test/', config={}, http=lab, on_finding=sink)
    result = asyncio.run(HeadersEngine().run(context))

    assert lab.sent == [('GET', 'https://lab.test/')]
    assert result['reported'] == len(found) >= 5

    titles = {report.affected_url for report in found}

    assert titles == {'https://lab.test/home'}
    assert any(report.affected_parameter == 'session' and report.severity == 'medium' for report in found)
    assert all(report.confidence == 'firm' for report in found)


def test_a_json_api_response_is_not_blamed_for_framing() -> None:
    issues = keys(assess('https://api.test/v1/users', {'Content-Type': 'application/json'}, ['t=1; Path=/']))

    assert 'csp' not in issues and 'clickjacking' not in issues and 'nosniff' not in issues
    assert {'hsts', 'cookie:t'} <= issues

def test_assess_cookies_flags_each_name_once() -> None:
    from app.core.scanners.headers import assess_cookies

    issues = assess_cookies('https://site.test/', ['auth=1; Path=/', 'auth=2; Secure; HttpOnly; SameSite=Lax', 'csrf=9; Secure; HttpOnly; SameSite=Strict'])

    assert keys(issues) == {'cookie:auth'}


class CrawlCookieLab:
    """
    The landing page sets only `session`; the crawl saw `auth` set elsewhere
    (at login), which the base response never shows.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        return {
            'url': 'https://lab.test/',
            'status_code': 200,
            'headers': {'Strict-Transport-Security': 'max-age=1', 'Content-Security-Policy': "frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Content-Type': 'text/html'},
            'set_cookies': ['session=xyz; Secure; HttpOnly; SameSite=Lax'],
            'body': '<html></html>',
        }


def test_the_engine_checks_cookies_the_crawl_saw_elsewhere() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='https://lab.test/', config={}, http=CrawlCookieLab(), on_finding=sink,
        artifacts={'cookies': ['auth=secret; Path=/', 'session=xyz; Secure; HttpOnly; SameSite=Lax']},
    )

    asyncio.run(HeadersEngine().run(context))

    assert [(r.affected_parameter, r.cwe_id) for r in found] == [('auth', 'CWE-1004')]
