"""
The scanner's own blind XXE check: an XML request that reflects nothing is
still caught when the parser fetches an external entity pointing at a
one-time callback URL.
"""

import asyncio

from app.engines.base import FindingReport, ScanContext
from app.engines.xxe import XxeEngine


BODY = '<?xml version="1.0"?><order><item>book</item></order>'


def answer(body: str = '<p>ok</p>', status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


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


class FetchingLab:
    """A parser that resolves external entities: it fetches the callback."""

    def __init__(self, oob: FakeOob) -> None:
        self.oob = oob

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        if isinstance(body, str) and 'oob.test/' in body:
            token = body.split('oob.test/', 1)[1].split('"', 1)[0].split('/', 1)[0]
            self.oob.hits.setdefault(token, []).append({'method': 'GET'})

        return answer()


class SealedLab:
    """A parser with entities off: it never fetches and never reflects."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        return answer()


def _run(lab, oob) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)
        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={}, http=lab, on_finding=sink,
        artifacts={'xml_points': []},
        inputs={'oob': oob, 'xml_points': [{'method': 'POST', 'path': '/xxe.php', 'body': BODY}]},
    )

    state = asyncio.run(XxeEngine().run(context))

    return [state, found]


def test_a_fetched_external_entity_is_a_finding() -> None:
    oob = FakeOob(ready=True)
    state, found = _run(FetchingLab(oob), oob)

    assert state == {'checked': 1, 'inband': 0, 'oob': 1}
    assert [(r.cwe_id, r.severity) for r in found] == [('CWE-611', 'high')]
    assert 'out-of-band' in found[0].title


def test_a_sealed_parser_is_not_a_finding() -> None:
    oob = FakeOob(ready=True)
    state, found = _run(SealedLab(), oob)

    assert state == {'checked': 1, 'inband': 0, 'oob': 0}
    assert found == []
