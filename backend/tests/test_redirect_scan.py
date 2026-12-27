"""
The scanner's own open-redirect check: it gives a parameter a canary
address on an unrelated host and reports it only when the answer redirects
the browser to that host. A parameter that merely echoes the value, or a
redirect the application keeps on its own host, is not reported.
"""

import asyncio

from app.core.scanners.redirect import CANARY_HOST, plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.redirect import RedirectEngine


def redirect(location: str, status: int = 302, url: str = 'http://lab.test/go') -> dict:
    return {'status_code': status, 'headers': {'Location': location}, 'url': url, 'body': ''}


def test_a_redirect_to_the_canary_host_is_a_finding() -> None:
    assert verdict('http://lab.test/go', redirect(f'https://{CANARY_HOST}/account')) is True
    assert verdict('http://lab.test/go', redirect(f'//{CANARY_HOST}/')) is True


def test_a_backslash_location_a_browser_sends_off_site_is_a_finding() -> None:
    assert verdict('http://lab.test/go', redirect(f'/\\{CANARY_HOST}/')) is True
    assert verdict('http://lab.test/go', redirect('/a\\b\\c')) is False


def test_a_redirect_the_application_keeps_on_its_own_host_is_not_a_finding() -> None:
    assert verdict('http://lab.test/go', redirect('/dashboard')) is False
    assert verdict('http://lab.test/go', redirect('https://lab.test/dashboard')) is False


def test_an_answer_that_does_not_redirect_is_not_a_finding() -> None:
    assert verdict('http://lab.test/go', {'status_code': 200, 'headers': {}, 'body': f'go to https://{CANARY_HOST}/'}) is False
    assert verdict('http://lab.test/go', redirect('', status=302)) is False


def test_the_plan_carries_the_canary_in_each_parameter() -> None:
    items = plan(['/go?next={{payload}}'], [], 'http://x.test/', 60)

    assert len(items) == 1 and items[0]['parameter'] == 'next'
    assert len(items[0]['requests']) == 3
    assert all(CANARY_HOST.replace('.', '%2E') in request['url'] or 'phantom-open-redirect' in request['url'] for request in items[0]['requests'].values())


class RedirectLab:
    """
    `/go?next=` puts the value straight into the `Location` of a redirect;
    `/safe?next=` always redirects to its own host whatever the value.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(url)
        value = (parse_qs(parts.query, keep_blank_values=True).get('next') or [''])[0]

        if parts.path == '/go':
            return {'status_code': 302, 'headers': {'Location': value}, 'url': url, 'body': ''}

        if parts.path == '/safe':
            return {'status_code': 302, 'headers': {'Location': '/home'}, 'url': url, 'body': ''}

        return {'status_code': 200, 'headers': {}, 'url': url, 'body': 'ok'}


def test_the_engine_finds_an_open_redirect_end_to_end() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=RedirectLab(), on_finding=sink,
        artifacts={'endpoints': ['/go?next={{payload}}', '/safe?next={{payload}}'], 'forms': []},
    )

    state = asyncio.run(RedirectEngine().run(context))

    assert state['checked'] == 2
    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/go', 'next', 'CWE-601')]
