"""
The scanner's own XPath-injection check: a value that closes a quote draws an
XPath error the balanced value does not, or an always-true condition comes
back as the original while an always-false one changes. A page that answers
the same to every value, or shows no XPath error, is not reported.
"""

import asyncio

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners.xpathi import error_engine, plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.xpathi import XPathInjectionEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body, 'blocked': False}


XPATH_ERROR = 'Warning: SimpleXMLElement::xpath(): Invalid expression in /var/www/search.php'


def test_an_xpath_error_is_recognised() -> None:
    assert error_engine(XPATH_ERROR) == 'libxml'
    assert error_engine('<p>no error here</p>') is None


def test_an_error_only_on_the_broken_value_is_a_finding() -> None:
    base = answer('<ul><li>a</li></ul>')
    answers = {
        'break': answer(XPATH_ERROR, status=500),
        'true':  answer('<ul><li>a</li></ul>'),
        'false': answer('<ul><li>a</li></ul>'),
    }

    assert verdict(base, answers, 'a') == ('error', 'libxml')


def test_a_true_false_difference_is_a_finding() -> None:
    base = answer('<ul><li>horror: Alien</li></ul>')
    answers = {
        'break': answer('<ul><li>horror: Alien</li></ul>'),
        'true':  answer('<ul><li>horror: Alien</li></ul>'),
        'false': answer('<ul></ul>'),
    }

    found = verdict(base, answers, 'horror')

    assert found is not None and found[0] == 'boolean'


def test_the_same_answer_to_every_value_is_not_a_finding() -> None:
    same = answer('<ul><li>a</li></ul>')

    assert verdict(same, {'break': same, 'true': same, 'false': same}, 'a') is None


def test_the_plan_builds_a_baseline_and_three_probes() -> None:
    items = plan(['/xmlsearch?genre={{payload}}'], [], 'http://x.test/', {}, 60)

    assert len(items) == 1 and items[0]['parameter'] == 'genre'
    assert set(items[0]['requests']) == {'base', 'break', 'true', 'false'}


class XPathLab:
    """
    `/xmlsearch?genre=` is spliced into an XPath query inside single quotes.
    An odd number of quotes leaves the expression unbalanced and the engine
    reports an error; a balanced value runs.
    """

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('genre') or [''])[0])

        if value.count("'") % 2 == 1:
            return answer(f'<b>Warning</b>: {XPATH_ERROR}', status=500)

        return answer('<ul><li>Alien</li></ul>')


class SafeLab:
    """`/xmlsearch?genre=` is bound as a variable, so no value breaks it."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        return answer('<ul><li>Alien</li></ul>')


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/xmlsearch?genre={{payload}}'], 'forms': [], 'form_defaults': [], 'parameter_values': []},
    )

    state = asyncio.run(XPathInjectionEngine().run(context))

    return [state, found]


def test_the_engine_finds_xpath_injection_end_to_end() -> None:
    state, found = _run(XPathLab())

    assert state['checked'] == 1 and state['error'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('genre', 'CWE-643', 'high')]


def test_the_engine_is_silent_on_a_safe_query() -> None:
    state, found = _run(SafeLab())

    assert state == {'checked': 1, 'error': 0, 'boolean': 0}
    assert found == []
