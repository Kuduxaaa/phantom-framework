"""
The scanner's own blind OS command-injection checks: a parameter that shows
no output is still caught when the shell fetches a one-time callback URL, or
when it waits only for a delaying value and not for a harmless control.
"""

import asyncio

import pytest

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners import timing
from app.engines.base import FindingReport, ScanContext
from app.engines.cmdi import CommandInjectionEngine


def answer(body: str = '<p>ok</p>', status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def _host(url: str) -> str:
    return unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('host') or [''])[0])


class FakeOob:
    def __init__(self, ready: bool = True) -> None:
        self._ready = ready
        self._n = 0
        self.hits: dict = {}

    @property
    def available(self) -> bool:
        return self._ready

    def mint(self, label: str = '') -> str:
        self._n += 1
        token = f'tok{self._n}'
        self.hits[token] = []
        return token

    def url(self, token: str) -> str:
        return f'http://oob.test/{token}'

    def host_form(self, token: str) -> str:
        return f'{token}.oob.test'

    def interactions(self, token: str) -> list:
        return list(self.hits.get(token, []))

    async def wait(self, token: str, seconds: float) -> list:
        return list(self.hits.get(token, []))


class CallbackLab:
    """`/ping?host=` runs a shell: a value that fetches a URL reaches it."""

    def __init__(self, oob: FakeOob) -> None:
        self.oob = oob

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = _host(url)

        if 'oob.test/' in value:
            token = value.split('oob.test/', 1)[1].split('/', 1)[0].split(' ', 1)[0]
            self.oob.hits.setdefault(token, []).append({'method': 'GET'})

        return answer()


class SleepLab:
    """`/ping?host=` runs a shell: a value that asks it to sleep waits."""

    def __init__(self, delay: float = 0.3) -> None:
        self.delay = delay

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        if 'sleep ' in _host(url):
            await asyncio.sleep(self.delay)

        return answer()


def _run(lab, oob=None) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)
        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/ping?host={{payload}}'], 'forms': [], 'form_defaults': []},
        inputs={'oob': oob} if oob is not None else {},
    )

    state = asyncio.run(CommandInjectionEngine().run(context))

    return [state, found]


def test_a_callback_is_a_finding() -> None:
    oob = FakeOob(ready=True)
    state, found = _run(CallbackLab(oob), oob=oob)

    assert state['oob'] == 1
    assert [(r.affected_parameter, r.cwe_id) for r in found] == [('host', 'CWE-78')]
    assert 'out-of-band' in found[0].title


@pytest.mark.usefixtures('_fast_timing')
def test_a_delay_is_a_finding() -> None:
    state, found = _run(SleepLab(delay=0.3))

    assert state['time'] == 1
    assert 'time-based' in found[0].title


@pytest.fixture
def _fast_timing(monkeypatch):
    monkeypatch.setattr(timing, 'CONFIRM_MIN', 0.15)
    monkeypatch.setattr(timing, 'CONFIRM_MARGIN', 0.1)
