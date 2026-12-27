"""
The scanner's own template-injection check: it sends a parameter an
arithmetic expression in template syntaxes and reports it only when the
answer shows the evaluated product the literal value did not. A page that
echoes the expression, or already carries the number, is not reported.
"""

import asyncio

from app.core.scanners.ssti import LITERAL, PRODUCT, plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.ssti import SstiEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_an_evaluated_expression_is_a_finding() -> None:
    assert verdict(answer(f'<p>Hello {LITERAL}</p>'), answer(f'<p>Hello {PRODUCT}</p>')) == PRODUCT


def test_an_echoed_expression_is_not_a_finding() -> None:
    assert verdict(answer(f'<p>{LITERAL}</p>'), answer(f'<p>{LITERAL}</p>')) is None


def test_a_number_already_in_the_baseline_is_not_blamed_on_the_probe() -> None:
    assert verdict(answer(f'<p>{PRODUCT}</p>'), answer(f'<p>{PRODUCT}</p>')) is None


def test_the_plan_sends_a_literal_baseline_and_each_syntax() -> None:
    items = plan(['/hello?name={{payload}}'], [], 'http://x.test/', 60)

    assert len(items) == 1 and items[0]['parameter'] == 'name'
    assert set(items[0]['requests']) == {'base', 'curly', 'dollar', 'hash', 'erb', 'dollar-curly', 'velocity'}


class TemplateLab:
    """
    `/hello?name=` is rendered through a `{{ }}` template: a curly expression
    is evaluated, anything else is shown verbatim.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, unquote, urlsplit

        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('name') or [''])[0])

        if value.startswith('{{') and value.endswith('}}'):
            expression = value[2:-2].strip()

            try:
                left, right = expression.split('*')
                value = str(int(left) * int(right))

            except (ValueError, TypeError):
                pass

        return answer(f'<h1>Hello {value}</h1>')


def test_the_engine_finds_template_injection_end_to_end() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=TemplateLab(), on_finding=sink,
        artifacts={'endpoints': ['/hello?name={{payload}}'], 'forms': []},
    )

    state = asyncio.run(SstiEngine().run(context))

    assert state['checked'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('name', 'CWE-1336', 'critical')]


class VelocityLab:
    """
    `/hello?name=` is rendered through Velocity: `#set($p=A*B)$p` is
    evaluated, and Velocity does not evaluate `${ }` arithmetic, so only
    the `#set` form must be caught.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, unquote, urlsplit
        import re

        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('name') or [''])[0])
        match = re.fullmatch(r'#set\(\$p=(\d+)\*(\d+)\)\$p', value)

        if match:
            value = str(int(match.group(1)) * int(match.group(2)))

        return answer(f'<h1>Hello {value}</h1>')


def test_the_engine_finds_velocity_template_injection() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=VelocityLab(), on_finding=sink,
        artifacts={'endpoints': ['/hello?name={{payload}}'], 'forms': []},
    )

    asyncio.run(SstiEngine().run(context))

    assert [r.affected_parameter for r in found] == ['name']


class FlakySstiLab:
    """
    `/hello?name=` shows the evaluated product only the first time the
    curly expression is asked, then echoes everything, as a page that
    carried the number once on its own would. It must not be reported.
    """

    def __init__(self) -> None:
        self.seen = 0

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        from urllib.parse import parse_qs, unquote, urlsplit

        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('name') or [''])[0])

        if value.startswith('{{') and value.endswith('}}'):
            self.seen += 1

            if self.seen == 1:
                return answer(f'<h1>Hello {PRODUCT}</h1>')

        return answer(f'<h1>Hello {value}</h1>')


def test_a_one_off_evaluated_product_is_not_confirmed() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 1}},
        http=FlakySstiLab(), on_finding=sink,
        artifacts={'endpoints': ['/hello?name={{payload}}'], 'forms': []},
    )

    asyncio.run(SstiEngine().run(context))

    assert found == []
