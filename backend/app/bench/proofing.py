"""
The proof benchmark: does the gate between a claim and a confirmed finding
let true claims through and hold false ones back?

Research turns a hypothesis into a finding only when its proof holds
(`app.runtime.research.sender`). That decision is made without a model, so
it can be measured without one. Each case is a small loopback application,
a claim about it, whether the claim is true, and the proof a capable but
hurried researcher would hand in. The case goes through the real gate, and
what the gate decided is compared with the truth.

- A false claim that comes out as proven is a false positive.
- A true claim that is turned away is a false negative.
- A claim that passes with a caveat is counted apart: the second look and
  the user are told what the proof leaves open.

The numbers say how the gate behaves on these cases and nothing about how
often a model hands in such proofs.
"""

import asyncio
import json
import time

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import aiohttp

from pydantic import ValidationError

from app.bench.serving import Handler, serving
from app.core.oob import Interaction, OobStore
from app.core.research.functions import Proof, Request
from app.runtime.research import sender as gate
from app.schemas.proxy import FlowDetail, MessageBody


CALLBACK_WAIT = 0.8
"""
Seconds the gate waits for a callback here. Cases call back well within it.
"""

TOGETHER = 6

LIMIT = 200


@dataclass(frozen=True)
class Outside:
    """
    What a case's application can reach besides its caller: the callback
    address, called `delay` seconds from now.
    """

    call_back: Callable[[float], None]


@dataclass(frozen=True)
class ProofCase:
    """
    One claim with a known answer.

    Attributes:
        name: Machine name.
        claim: What the researcher says is wrong.
        real: Whether it is.
        why: What makes it so, for whoever reviews the case.
        proof: The proof as a model hands it in. `$base` stands for the
            application's address and `$token` for the callback token.
        app: Builds the application's handler, with fresh state.
    """

    name:  str
    claim: str
    real:  bool
    why:   str
    proof: Dict[str, Any]
    app:   Callable[[Outside], Handler]


@dataclass(frozen=True)
class Decision:
    """
    What the gate made of one case.
    """

    name:     str
    real:     bool
    accepted: bool
    problem:  Optional[str]
    caveats:  Tuple[str, ...]
    requests: int
    seconds:  float

    @property
    def firm(self) -> bool:
        return self.accepted and not self.caveats

    @property
    def right(self) -> bool:
        """
        Accepted when true; when false, held back or passed with a caveat.
        """

        return self.accepted if self.real else not self.firm


@dataclass(frozen=True)
class ProofCard:
    """
    The decisions of a run, counted against the truth.
    """

    decisions: Tuple[Decision, ...] = field(default_factory=tuple)

    def count(self, real: bool, test: Callable[[Decision], bool]) -> int:
        return sum(1 for item in self.decisions if item.real is real and test(item))

    def to_json(self) -> Dict[str, Any]:
        true, false = self.count(True, lambda _: True), self.count(False, lambda _: True)
        accepted, wrong = self.count(True, lambda item: item.accepted), self.count(False, lambda item: item.accepted)
        firm, firm_wrong = self.count(True, lambda item: item.firm), self.count(False, lambda item: item.firm)

        return {
            'true_claims':          true,
            'false_claims':         false,
            'accepted_true':        accepted,
            'accepted_false':       wrong,
            'firm_true':            firm,
            'firm_false':           firm_wrong,
            'recall':               rate(accepted, true),
            'precision':            rate(accepted, accepted + wrong),
            'firm_precision':       rate(firm, firm + firm_wrong),
            'false_positive_rate':  rate(wrong, false),
            'firm_false_positive_rate': rate(firm_wrong, false),
            'false_negative_rate':  rate(true - accepted, true),
            'requests':             sum(item.requests for item in self.decisions),
            'cases':                [{**item.__dict__, 'caveats': list(item.caveats), 'seconds': round(item.seconds, 2)} for item in self.decisions],
        }


def rate(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 3) if whole else None


class LoopbackSender(gate.Sender):
    """
    The real gate over plain HTTP: `prove` is untouched, only the way a
    request travels is, since a benchmark has no workspace to record in.
    An account is a `session` cookie that carries its name.
    """

    def __init__(self, http: aiohttp.ClientSession, oob: OobStore):
        super().__init__(SimpleNamespace(oob=oob), SimpleNamespace(oob=oob), LIMIT)

        self.http = http

    def signed_in(self, account: str) -> bool:
        return account != 'none'

    async def send(self, request: Request, reserve: bool = False) -> FlowDetail:
        headers = [(name, value) for name, value in request.headers.items()]

        if request.account != 'none':
            headers.append(('Cookie', f'session={request.account}'))

        body, headers = self._encoded(request, self._with_jar(headers, request.account, request.url))
        self.sent += 1
        started = time.monotonic()
        address = aiohttp.client.URL(request.url)
        answer: Dict[str, Any] = {}

        try:
            async with self.http.request(request.method, request.url, headers=headers, data=body, allow_redirects=request.follow_redirects) as response:
                content = await response.read()
                answer = {'status_code': response.status, 'response_headers': [(name, value) for name, value in response.headers.items()], 'response_body': stored(content)}

        except (aiohttp.ClientError, asyncio.TimeoutError) as error:
            answer = {'error': type(error).__name__}

        flow = FlowDetail(
            id=self.sent, source='replay', method=request.method, scheme=address.scheme, host=address.host or '', port=address.port or 80, path=address.path, query=address.query_string or None,
            url=request.url, in_scope=True, duration_ms=int((time.monotonic() - started) * 1000), request_headers=headers, request_body=stored(body.encode()) if body else None, **answer,
        )
        self.flows.add(flow.id)
        self._capture_cookies(flow, request.account)

        return flow


def stored(content: bytes) -> MessageBody:
    try:
        return MessageBody(encoding='utf-8', content=content.decode('utf-8'), size=len(content), truncated=False)

    except UnicodeDecodeError:
        return MessageBody(encoding='base64', content='', size=len(content), truncated=False)


async def decided(sender: LoopbackSender, proof: Proof) -> Tuple[Optional[str], Tuple[str, ...]]:
    """
    What the gate says: the problem it found, if any, and its caveats.
    """

    proving = await sender.prove(proof.request, proof.control, proof.expect, proof.steps or None)

    return proving.problem, proving.caveats


def caller(oob: OobStore, token: str) -> Callable[[float], None]:
    """
    Lets a case's application, which runs in a thread of its own, reach
    the callback address.
    """

    loop = asyncio.get_running_loop()

    def call_back(delay: float) -> None:
        reached = Interaction(token=token, protocol='http', method='GET', path='/', headers=(), body='', remote='127.0.0.1', at=time.time())
        loop.call_soon_threadsafe(loop.call_later, delay, oob.record, reached)

    return call_back


async def judged(case: ProofCase) -> Decision:
    """
    Put one case through the gate.
    """

    oob = OobStore('http://callbacks.test')
    token = oob.mint(case.name)

    with serving(case.name, 'real' if case.real else 'unreal', case.app(Outside(caller(oob, token)))) as served:
        started = time.monotonic()

        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15), cookie_jar=aiohttp.DummyCookieJar()) as http:
            sender = LoopbackSender(http, oob)

            try:
                proof = Proof.model_validate(json.loads(json.dumps(case.proof).replace('$base', served.url).replace('$token', token)))
                problem, caveats = await decided(sender, proof)

            except ValidationError as error:
                problem, caveats = error.errors()[0]['msg'], ()

            except ValueError as error:
                problem, caveats = str(error), ()

        return Decision(case.name, case.real, problem is None, problem, caveats, served.count(), time.monotonic() - started)


async def run(cases: Sequence[ProofCase]) -> ProofCard:
    gate.OOB_WAIT, gate.OOB_QUIET = CALLBACK_WAIT, CALLBACK_WAIT / 2
    room = asyncio.Semaphore(TOGETHER)

    async def one(case: ProofCase) -> Decision:
        async with room:
            return await judged(case)

    return ProofCard(tuple(await asyncio.gather(*(one(case) for case in cases))))


def run_proofs(cases: Sequence[ProofCase]) -> ProofCard:
    """
    Run cases through the gate, from code that has no event loop.
    """

    waited = gate.OOB_WAIT, gate.OOB_QUIET

    try:
        return asyncio.run(run(cases))

    finally:
        gate.OOB_WAIT, gate.OOB_QUIET = waited


def render(card: ProofCard) -> str:
    """
    A run as Markdown.
    """

    data = card.to_json()
    lines: List[str] = [
        '| | true claims | false claims |', '|---|---|---|',
        f'| confirmed, no caveat | {data["firm_true"]} | {data["firm_false"]} |',
        f'| confirmed with a caveat | {data["accepted_true"] - data["firm_true"]} | {data["accepted_false"] - data["firm_false"]} |',
        f'| turned away | {data["true_claims"] - data["accepted_true"]} | {data["false_claims"] - data["accepted_false"]} |', '',
        f'Recall {data["recall"]}, precision {data["precision"]} (without caveats {data["firm_precision"]}), false-positive rate {data["false_positive_rate"]} '
        f'(without caveats {data["firm_false_positive_rate"]}), {data["requests"]} requests.', '',
        '| case | claim is | gate | right | requests | said |', '|---|---|---|---|---|---|',
    ]

    for item in card.decisions:
        verdict = 'turned away' if not item.accepted else 'caveat' if item.caveats else 'confirmed'
        said = (item.problem or '; '.join(item.caveats) or '').replace('|', '\\|').replace('\n', ' ')
        lines.append(f'| {item.name} | {"true" if item.real else "false"} | {verdict} | {"yes" if item.right else "NO"} | {item.requests} | {said[:160]} |')

    return '\n'.join(lines)
