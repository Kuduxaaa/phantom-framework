"""
The scanner's own SSRF check: it points an address-like parameter at a
one-time callback URL and at the cloud-metadata address, and reports the
parameter only when the server calls back or returns a metadata listing. A
parameter that carries no address, and a server that fetches nothing, are
not reported.
"""

import asyncio

from urllib.parse import parse_qs, unquote, urlsplit

from app.core.scanners.ssrf import candidates, metadata_verdict, wants_url
from app.engines.base import FindingReport, ScanContext
from app.engines.ssrf import SsrfEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


METADATA_BODY = 'ami-id\nami-launch-index\ninstance-id\nlocal-hostname\n'


def test_wants_url_spots_address_like_parameters() -> None:
    assert wants_url('url', None) and wants_url('redirect_uri', None) and wants_url('image', None)
    assert wants_url('q', 'http://example.com/x')
    assert not wants_url('q', 'hello') and not wants_url('firstname', 'bob')


def test_metadata_verdict_needs_a_marker_the_baseline_lacked() -> None:
    assert metadata_verdict(answer('<p>ok</p>'), answer(METADATA_BODY)) == 'ami-id'
    assert metadata_verdict(answer(METADATA_BODY), answer(METADATA_BODY)) is None


def test_candidates_keep_only_address_like_parameters() -> None:
    items = candidates(['/fetch?url={{payload}}', '/hello?name={{payload}}'], [], 'http://x.test/', 40, {})

    assert [item['parameter'] for item in items] == ['url']


class FakeOob:
    """A stand-in out-of-band store that records a callback on demand."""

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


class SsrfLab:
    """
    `/fetch?url=` is fetched server-side. A metadata address returns the
    listing; a callback URL makes the server reach it (recorded on the oob).
    """

    def __init__(self, oob: FakeOob, metadata: bool = True, fetch: bool = True) -> None:
        self.oob = oob
        self.metadata = metadata
        self.fetch = fetch

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('url') or [''])[0])

        if self.metadata and '169.254.169.254' in value:
            return answer(METADATA_BODY)

        if self.fetch and 'oob.test/' in value:
            token = value.split('oob.test/', 1)[1].split('/', 1)[0].split('?', 1)[0]
            self.oob.hits.setdefault(token, []).append({'method': 'GET'})
            return answer('<p>fetched</p>')

        return answer('<p>ok</p>')


class SafeLab:
    """`/fetch?url=` is not fetched: the value is only shown back."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        value = unquote((parse_qs(urlsplit(url).query, keep_blank_values=True).get('url') or [''])[0])

        return answer(f'<p>{value}</p>')


def _run(lab, oob=None) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)
        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/fetch?url={{payload}}'], 'forms': [], 'form_defaults': [], 'parameter_values': []},
        inputs={'oob': oob} if oob is not None else {},
    )

    state = asyncio.run(SsrfEngine().run(context))

    return [state, found]


def test_the_engine_finds_ssrf_by_metadata() -> None:
    state, found = _run(SsrfLab(FakeOob(ready=False), metadata=True, fetch=False))

    assert state['checked'] == 1 and state['metadata'] == 1
    assert [(r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('url', 'CWE-918', 'critical')]


def test_the_engine_finds_ssrf_by_callback() -> None:
    oob = FakeOob(ready=True)
    state, found = _run(SsrfLab(oob, metadata=False, fetch=True), oob=oob)

    assert state['checked'] == 1 and state['oob'] == 1
    assert [(r.affected_parameter, r.cwe_id) for r in found] == [('url', 'CWE-918')]


def test_the_engine_is_silent_when_nothing_is_fetched() -> None:
    oob = FakeOob(ready=True)
    state, found = _run(SafeLab(), oob=oob)

    assert state == {'checked': 1, 'oob': 0, 'metadata': 0}
    assert found == []
