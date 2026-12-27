"""
The scanner's own path-traversal check: it gives a parameter a value that
climbs out of the served directory to a known system file and reports it
only when the answer discloses that file's unmistakable content. An error
page, a normal answer, or a page that already carries the signature is not
reported.
"""

import asyncio

from app.core.scanners.traversal import plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.traversal import TraversalEngine


PASSWD = 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'

WIN_INI = '; for 16-bit app support\n[fonts]\n[extensions]\n'


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_a_disclosed_password_file_is_a_finding() -> None:
    assert verdict(answer('<h1>Not found</h1>'), answer(PASSWD)) == 'unix'


def test_a_disclosed_windows_ini_is_a_finding() -> None:
    assert verdict(answer('<h1>Not found</h1>'), answer(WIN_INI)) == 'windows'


def test_a_windows_ini_known_only_by_the_16_bit_marker_is_labelled_windows() -> None:
    assert verdict(answer('<h1>Not found</h1>'), answer('; for 16-bit app support\nMAPI=1\n')) == 'windows'


def test_a_signature_already_in_the_baseline_is_not_blamed_on_the_probe() -> None:
    assert verdict(answer(PASSWD), answer(PASSWD)) is None


def test_an_ordinary_answer_is_not_a_finding() -> None:
    assert verdict(answer('<h1>Welcome</h1>'), answer('<h1>File not found</h1>')) is None


def test_the_plan_tries_several_payloads_with_a_benign_baseline() -> None:
    items = plan(['/download?file={{payload}}'], [], 'http://x.test/', 60)

    assert len(items) == 1 and items[0]['parameter'] == 'file'
    assert 'base' in items[0]['requests'] and 'phantom' in items[0]['requests']['base']['url']
    assert 'etc%2Fpasswd' in items[0]['requests']['unix']['url'] or 'etc%2fpasswd' in items[0]['requests']['unix']['url']


class TraversalLab:
    """
    `/read?file=` opens the path it is given from a base directory: a value
    that climbs out and names `/etc/passwd` returns it; anything else is a
    not-found page.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, unquote, urlsplit

        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('file') or [''])[0])

        if value.endswith('etc/passwd') and '..' in value:
            return answer(PASSWD)

        return answer('<h1>File not found</h1>', status=404)


def test_the_engine_finds_path_traversal_end_to_end() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=TraversalLab(), on_finding=sink,
        artifacts={'endpoints': ['/read?file={{payload}}'], 'forms': []},
    )

    state = asyncio.run(TraversalEngine().run(context))

    assert state['checked'] == 1
    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/read', 'file', 'CWE-22')]
