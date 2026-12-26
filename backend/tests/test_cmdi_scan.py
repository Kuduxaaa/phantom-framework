"""
The scanner's own OS command-injection check: it asks the shell, after a
separator, to echo a marker spelled with an empty command substitution, and
reports the parameter only when the marker comes back collapsed. A page that
merely reflects the value carries the `$()` the shell would have removed, so
a reflection is not reported.
"""

import asyncio
import re

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners.cmdi import plan, token, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.cmdi import CommandInjectionEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_a_collapsed_marker_is_a_finding() -> None:
    marker, spelled = token()

    assert verdict(answer(f'<pre>{marker}</pre>'), marker) == marker


def test_a_reflected_payload_is_not_a_finding() -> None:
    marker, spelled = token()

    # The shell would have removed the `$()`; a reflection keeps it, so the
    # collapsed marker is not present.
    assert verdict(answer(f'<pre>; echo {spelled}</pre>'), marker) is None


def test_no_answer_is_not_a_finding() -> None:
    marker, _ = token()

    assert verdict(answer('', status=0), marker) is None


def test_the_plan_covers_each_separator() -> None:
    _, spelled = token()
    items = plan(['/ping?host={{payload}}'], [], 'http://x.test/', 60, spelled)

    assert len(items) == 1 and items[0]['parameter'] == 'host'
    assert len(items[0]['requests']) == 6


class ShellLab:
    """
    `/ping?host=` is passed to a shell: a command separator ends the ping and
    the echo runs, so `echo x$()y` prints `xy`. Anything with no separator is
    shown back unchanged.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('host') or [''])[0])

        if not re.search(r'[;|&\n]', value):
            return answer(f'<pre>PING {value}</pre>')

        ran = ' '.join(match.group(1).replace('$()', '').replace('`', '').strip() for match in re.finditer(r'echo\s+([^;|&\n"\']+)', value))

        return answer(f'<pre>PING\n{ran}</pre>')


class EscapingLab:
    """`/ping?host=` shows the value back with no shell, so nothing runs."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('host') or [''])[0])

        return answer(f'<pre>PING {value}</pre>')


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/ping?host={{payload}}'], 'forms': [], 'form_defaults': []},
    )

    state = asyncio.run(CommandInjectionEngine().run(context))

    return [state, found]


def test_the_engine_finds_command_injection_end_to_end() -> None:
    state, found = _run(ShellLab())

    assert state['checked'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('host', 'CWE-78', 'critical')]


def test_the_engine_is_silent_when_nothing_runs() -> None:
    state, found = _run(EscapingLab())

    assert state == {'checked': 1, 'output': 0, 'time': 0, 'oob': 0}
    assert found == []
