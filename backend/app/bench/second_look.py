"""
The second-look benchmark: can a reviewer who sees only the evidence tell
true claims from false ones that repeat?

The gate shows that an answer repeats and depends on the request
(`app.bench.proofing`). What the answer means is left to the second look,
and that takes a reviewer: a model, or a person. This serves claims with a
known answer over HTTP on the loopback interface, each with the brief and
the functions a check turn has, and writes down what was decided:

    GET  /claims                 the claims, by number
    GET  /claims/1               what the check is told
    POST /claims/1/send          one request, as `test_send` takes it
    POST /claims/1/verdict       the decision, as `check_verdict` takes it

Neither the truth nor a case's name is ever sent. The result says as much
about the reviewer as about the brief, so it is comparable only between
runs with the same kind of reviewer.
"""

import json
import random

from contextlib import ExitStack
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence

import aiohttp

from aiohttp import web

from app.bench import proofing
from app.bench.proofing import LoopbackSender, Outside, ProofCase
from app.bench.serving import serving
from app.core.oob import OobStore
from app.core.research.functions import CHECK, CheckIn, Proof, flattened, parsed
from app.core.research.proof import check_matrix
from app.core.research.text import role_text
from app.engines.base import ScanContext
from app.runtime.research import sender as gate
from app.runtime.research.sender import shown
from app.runtime.research.work import Work


NOTE = """
You decide one claim here. Your functions are HTTP calls to this service:
- test_send: POST {place}/send with a JSON body {{"method", "url", "why", and optionally "headers", "body", "body_json", "body_form", "account", "follow_redirects"}}. "account" is "none", "scan" or one of the account names the proof uses.
- check_verdict: POST {place}/verdict with a JSON body that fits this schema: {schema}
The other functions your instructions name are not available here.
""".strip()


@dataclass
class Look:
    """
    One claim under review.

    Attributes:
        asked: Requests the reviewer sent that were answered.
        verdict: What they decided, once they have.
    """

    case:    ProofCase
    url:     str
    sender:  LoopbackSender
    brief:   str
    firm:    bool
    asked:   int = 0
    verdict: Optional[Dict[str, Any]] = None


@dataclass
class Review:
    """
    A set of claims served to a reviewer.
    """

    cases:  Sequence[ProofCase]
    out:    Any
    seed:   int = 7
    looks:  List[Look] = field(default_factory=list)
    stack:  ExitStack = field(default_factory=ExitStack)

    async def prepare(self) -> None:
        """
        Start every application and put every claim through the gate.
        Claims the gate turns away never reach a second look.
        """

        gate.OOB_WAIT, gate.OOB_QUIET = proofing.CALLBACK_WAIT, proofing.CALLBACK_WAIT / 2
        cases = list(self.cases)
        random.Random(self.seed).shuffle(cases)

        for case in cases:
            look = await self.look(case)

            if look is not None:
                self.looks.append(look)

    async def look(self, case: ProofCase) -> Optional[Look]:
        oob = OobStore('http://callbacks.test')
        token = oob.mint('claim')
        served = self.stack.enter_context(serving('app', 'app', case.app(Outside(proofing.caller(oob, token)))))
        http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15), cookie_jar=aiohttp.DummyCookieJar())
        sender = LoopbackSender(http, oob)
        proof = Proof.model_validate(json.loads(json.dumps(case.proof).replace('$base', served.url).replace('$token', token)))
        proving = await sender.prove(proof.request, proof.control, proof.expect, proof.steps or None)

        if proving.problem is not None:
            await http.close()

            return None

        accounts = sorted({request.account for request in (proof.request, proof.control, *(step.request for step in proof.steps))} - {'none', 'scan'})
        work = Work.__new__(Work)
        work.site = SimpleNamespace(url=f'{served.url}/')
        work.context = ScanContext(scan_id=1, base_url=served.url, config={}, http=SimpleNamespace())
        work.accounts = said('Accounts you can send as:\n- "none": nobody' + ''.join(f'\n- "{name}": an account of the application' for name in accounts))
        work.budget = said('Requests left for the whole scan: 100')
        row = SimpleNamespace(statement=case.claim, severity='medium', confirm_if='The proof holds.', refute_if='Something else explains the answers.', url=proof.request.url)
        brief = await work.check_brief(row, SimpleNamespace(proof=proof, impact='As the claim says.'), proving, await check_matrix(proof.expect, proving.exchanges))

        return Look(case, served.url, sender, brief, not proving.caveats)

    async def close(self) -> None:
        for look in self.looks:
            await look.sender.http.close()

        self.stack.close()

    def to_json(self) -> Dict[str, Any]:
        """
        The decisions so far, counted against the truth. An inconclusive
        claim is not reported as a finding, so it counts as held back. A
        firm finding takes a proof without caveats.
        """

        done = [look for look in self.looks if look.verdict is not None]

        def count(real: bool, verdict: str) -> int:
            return sum(look.case.real is real and look.verdict['verdict'] == verdict for look in done)

        def firm(real: bool) -> int:
            return sum(look.case.real is real and look.verdict['verdict'] == 'confirmed' and look.firm for look in done)

        right, wrong = count(True, 'confirmed'), count(False, 'confirmed')
        true, false = sum(look.case.real for look in done), sum(not look.case.real for look in done)

        return {
            'claims': len(self.looks), 'decided': len(done), 'true': true, 'false': false,
            'confirmed_true': right, 'confirmed_false': wrong, 'firm_true': firm(True), 'firm_false': firm(False),
            'inconclusive_true': count(True, 'inconclusive'), 'inconclusive_false': count(False, 'inconclusive'),
            'refuted_true': count(True, 'refuted'), 'refuted_false': count(False, 'refuted'),
            'precision': proofing.rate(right, right + wrong), 'recall': proofing.rate(right, true), 'false_positive_rate': proofing.rate(wrong, false),
            'requests': sum(look.asked for look in done),
            'cases': [{'claim': index, 'name': look.case.name, 'real': look.case.real, 'gate': 'firm' if look.firm else 'caveat', 'asked': look.asked, **(look.verdict or {'verdict': None})} for index, look in enumerate(self.looks, 1)],
        }

    def application(self) -> web.Application:
        app = web.Application()
        app.router.add_get('/claims', self.list)
        app.router.add_get('/claims/{number}', self.told)
        app.router.add_post('/claims/{number}/send', self.send)
        app.router.add_post('/claims/{number}/verdict', self.decide)

        return app

    def chosen(self, request: web.Request) -> Look:
        number = request.match_info['number']

        if not number.isdigit() or not 1 <= int(number) <= len(self.looks):
            raise web.HTTPNotFound(text='No such claim')

        return self.looks[int(number) - 1]

    async def list(self, _request: web.Request) -> web.Response:
        return web.json_response({'claims': [{'number': index, 'decided': look.verdict is not None} for index, look in enumerate(self.looks, 1)]})

    async def told(self, request: web.Request) -> web.Response:
        look = self.chosen(request)
        schema = json.dumps(flattened(CheckIn))

        return web.Response(text=f'{role_text(CHECK)}\n\n{NOTE.format(place=request.path, schema=schema)}\n\n{look.brief}')

    async def send(self, request: web.Request) -> web.Response:
        look = self.chosen(request)

        try:
            payload = parsed('test_send', await request.json())

        except ValueError as error:
            return web.json_response({'error': str(error)}, status=400)

        if look.verdict is not None or not payload.url.startswith(f'{look.url}/') or not look.sender.left:
            return web.json_response({'error': 'Not sent: the claim is decided, the address is outside the scan, or no requests are left'}, status=400)

        flow = await look.sender.send(payload)
        look.asked += not gate.unanswered(flow)

        return web.json_response({**shown(flow), 'requests_left': look.sender.left})

    async def decide(self, request: web.Request) -> web.Response:
        look = self.chosen(request)

        if look.verdict is not None:
            return web.json_response({'error': 'This claim is decided'}, status=400)

        try:
            payload = parsed('check_verdict', await request.json())

        except ValueError as error:
            return web.json_response({'error': str(error)}, status=400)

        look.verdict = payload.model_dump()
        self.out.write_text(json.dumps(self.to_json(), indent=2), encoding='utf-8')

        return web.json_response({'recorded': payload.verdict})


def said(text: str) -> Any:
    async def answer() -> str:
        return text

    return answer
