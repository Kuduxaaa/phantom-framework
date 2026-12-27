"""
The scanner's own open-redirect check: it gives a parameter a canary
address on an unrelated host and reports it only when the answer redirects
the browser to that host. A parameter that merely echoes the value, or a
redirect the application keeps on its own host, is not reported.
"""

import asyncio

from app.core.scanners.redirect import CANARY_HOST, body_target, plan, verdict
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


def test_a_body_redirect_to_the_canary_host_is_a_finding() -> None:
    def page(body: str) -> dict:
        return {'status_code': 200, 'headers': {}, 'body': body}

    # A meta refresh and a script that set location to the canary host.
    assert body_target(page(f'<meta http-equiv="refresh" content="0; url=https://{CANARY_HOST}/">')) is True
    assert body_target(page(f'<script>location.replace("https://{CANARY_HOST}/")</script>')) is True
    assert body_target(page(f'<script>window.location = "//{CANARY_HOST}"</script>')) is True


def test_the_host_merely_echoed_into_the_page_is_not_a_body_redirect() -> None:
    def page(body: str) -> dict:
        return {'status_code': 200, 'headers': {}, 'body': body}

    # The value reflected as text, in a link the user must click, or in an
    # input is not a redirect the browser follows on its own.
    assert body_target(page(f'<p>Taking you to https://{CANARY_HOST}/ now</p>')) is False
    assert body_target(page(f'<a href="https://{CANARY_HOST}/">continue</a>')) is False
    assert body_target(page(f'<input name="next" value="https://{CANARY_HOST}/">')) is False
    assert body_target(page(f'<script>if (location.host === "{CANARY_HOST}") ok()</script>')) is False


class RedirectLab:
    """
    `/go?next=` puts the value straight into the `Location` of a redirect;
    `/meta?next=` reflects it into a meta-refresh target; `/safe?next=`
    always redirects to its own host whatever the value.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, unquote, urlsplit

        parts = urlsplit(url)
        value = (parse_qs(parts.query, keep_blank_values=True).get('next') or [''])[0]

        if parts.path == '/go':
            return {'status_code': 302, 'headers': {'Location': value}, 'url': url, 'body': ''}

        if parts.path == '/meta':
            page = f'<html><head><meta http-equiv="refresh" content="0; url={unquote(value)}"></head></html>'
            return {'status_code': 200, 'headers': {}, 'url': url, 'body': page}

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
        artifacts={'endpoints': ['/go?next={{payload}}', '/meta?next={{payload}}', '/safe?next={{payload}}'], 'forms': []},
    )

    state = asyncio.run(RedirectEngine().run(context))

    assert state['checked'] == 3

    by_url = {r.affected_url: r for r in found}
    assert set(by_url) == {'http://lab.test/go', 'http://lab.test/meta'}
    # The header redirect is firm; the meta-refresh one is reported, but
    # at lower confidence because the browser has to run the page.
    assert by_url['http://lab.test/go'].confidence == 'firm'
    assert by_url['http://lab.test/meta'].confidence == 'tentative'
    assert by_url['http://lab.test/meta'].cwe_id == 'CWE-601'
