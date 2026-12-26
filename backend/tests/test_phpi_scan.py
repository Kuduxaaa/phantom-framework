"""
The scanner's own PHP code-injection check: it sends a parameter an
arithmetic expression written as PHP and reports it only when the answer
shows the computed product the neutral baseline did not. A page that echoes
the expression, or already carries the number, is not reported.
"""

import asyncio
import re

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners.phpi import BASELINE, PRODUCT, plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.phpi import PhpInjectionEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_an_evaluated_expression_is_a_finding() -> None:
    assert verdict(answer(f'<p>{BASELINE}</p>'), answer(f'<p>{PRODUCT}</p>')) == PRODUCT


def test_an_echoed_expression_is_not_a_finding() -> None:
    assert verdict(answer('<p>31337x1337</p>'), answer('<p>31337*1337</p>')) is None


def test_a_number_already_in_the_baseline_is_not_blamed_on_the_probe() -> None:
    assert verdict(answer(f'<p>{PRODUCT}</p>'), answer(f'<p>{PRODUCT}</p>')) is None


def test_the_plan_sends_a_neutral_baseline_and_each_shape() -> None:
    items = plan(['/calc?message={{payload}}'], [], 'http://x.test/', 60)

    assert len(items) == 1 and items[0]['parameter'] == 'message'
    assert set(items[0]['requests']) == {'base', 'bare', 'print', 'double', 'single', 'statement', 'concat'}


class PhpLab:
    """
    `/calc?message=` is run through `eval`, so any `a*b` in the value is
    computed. Text with no multiplication is shown back unchanged.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('message') or [''])[0])
        run = re.sub(r'(\d+)\*(\d+)', lambda m: str(int(m.group(1)) * int(m.group(2))), value)

        return answer(f'<p>{run}</p>')


class EchoLab:
    """`/calc?message=` shows the value back verbatim, so nothing is computed."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('message') or [''])[0])

        return answer(f'<p>{value}</p>')


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/calc?message={{payload}}'], 'forms': [], 'form_defaults': []},
    )

    state = asyncio.run(PhpInjectionEngine().run(context))

    return [state, found]


def test_the_engine_finds_php_injection_end_to_end() -> None:
    state, found = _run(PhpLab())

    assert state['checked'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('message', 'CWE-94', 'critical')]


def test_the_engine_is_silent_on_an_echo() -> None:
    state, found = _run(EchoLab())

    assert state == {'checked': 1, 'found': 0}
    assert found == []
