"""
The scanner's own time-based blind SQL-injection check: a parameter that
shows no error and no true/false difference is still caught when it answers
slowly only for a value that asks the database to wait, confirmed against a
quick control value.
"""

import asyncio

import pytest

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners import timing
from app.core.scanners.sqli import DELAY
from app.engines.base import FindingReport, ScanContext
from app.engines.injection import InjectionEngine


def answer(body: str = '<p>ok</p>', status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def _value(url: str) -> str:
    return unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('id') or [''])[0])


WAITS = (f'SLEEP({DELAY})', f'pg_sleep({DELAY})', f"WAITFOR DELAY '0:0:{DELAY}'")


class SleepLab:
    """`/item?id=` waits when the value asks the database to sleep."""

    def __init__(self, delay: float = 0.3) -> None:
        self.delay = delay

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = _value(url)

        if any(token in value for token in WAITS):
            await asyncio.sleep(self.delay)

        return answer()


class SteadyLab:
    """`/item?id=` always answers quickly, whatever the value."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        return answer()


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)
        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/item?id={{payload}}'], 'forms': [], 'form_defaults': [], 'parameter_values': [], 'path_points': []},
    )

    state = asyncio.run(InjectionEngine().run(context))

    return [state, found]


@pytest.fixture(autouse=True)
def _fast_timing(monkeypatch):
    monkeypatch.setattr(timing, 'CONFIRM_MIN', 0.15)
    monkeypatch.setattr(timing, 'CONFIRM_MARGIN', 0.1)


def test_a_delay_that_follows_the_payload_is_a_finding() -> None:
    state, found = _run(SleepLab(delay=0.3))

    assert state['time'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.confidence) for r in found] == [('id', 'CWE-89', 'firm')]
    assert 'time-based' in found[0].title


def test_a_steadily_quick_page_is_not_a_finding() -> None:
    state, found = _run(SteadyLab())

    assert state['time'] == 0 and found == []


class TimeoutLab:
    """A filter drops every sleep payload, so its request ends in a timeout."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        if any(token in _value(url) for token in WAITS):
            return {'status_code': None, 'body': '', 'error': 'timed out', 'elapsed': 9.0}

        return answer()


def test_a_request_that_times_out_is_not_a_delay() -> None:
    state, found = _run(TimeoutLab())

    assert state['time'] == 0 and found == []
