"""
One scan's research being carried out.

The order is decided here and never by a model: look at what is known,
take the most promising open hypothesis (the user's pick first), test it
in a conversation of its own, check a claimed proof apart from whoever
found it, and look again at what the answers changed, until nothing is
open or a limit is reached.
"""

import asyncio
import json
import re
import time
from urllib.parse import urlsplit, urlencode

from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Awaitable, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import func, select, update

from app.agents.providers.types import ToolSpec
from app.core.agents.principal import Principal
from app.core.events import Event
from app.core.exceptions import InvalidStateError, PhantomError
from app.core.redaction import redact_text
from app.core.reports.severity import rank
from app.core.research.functions import CHECK, LOOK, MAX_ADDED, SAFE_METHODS, TEST, Proof, Request, parsed, specs
from app.core.research import surface
from app.core.research.proof import check_matrix
from app.core.research.standing import LEGEND, findings_text
from app.core.research.surface import Listed, bullets, listed_everywhere, section
from app.core.research.text import role_text
from app.core.research.rivals import MOST, listed, showed
from app.core.research.weighing import Proving, unanswered
from app.core.team.duties import READ
from app.engines.base import FindingReport, ScanContext
from app.engines.signature import strip_query
from app.models import AgentConversation, AiProvider, AiUsage, Finding, FindingStatus, Scan, ScanHypothesis, ScanResearchStep, SessionProfile
from app.runtime.research.sender import Refused, Sender, Site, changes_data, described, shown
from app.services.agents import AgentServices
from app.services.finding_requests import FindingRequestService
from app.services.notes.link_service import NoteLinkService
from app.services.providers.policy import PROVIDER_BRIDGE
from app.services.providers.turns.calls import TurnStopped, wait_for_decision
from app.utils.logger import logger


EVENT = 'scan.research'

MAX_HYPOTHESES = 40

MAX_LOOKS = 3

DIRECTED_LOOKS = 6
"""
How many times a scan looks for what to test next. An open-ended scan
stops at MAX_LOOKS so it does not wander; a scan with an objective keeps
reflecting toward it for longer, since the objective itself bounds the
wandering the lower cap guards against. Both stay inside the scan's
request, time and token limits.
"""

LOOK_REQUESTS = 25

# {{name}} substitution for request chaining within a turn.
_VAR = re.compile(r'\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}')

PROOF_TRIES = 3

SENT = ('First time', 'Second time', 'Control', 'Control again')
"""
The exchanges of a proof, as the second look is told of them.
"""

TRIED_SHOWN = 1_500
"""
Characters of an answer to one of Phantom's own requests in that brief.
"""

CHECK_TRIES = 2

NO_CALLBACKS = 'Callbacks are not set up here: callback_create is not offered, and a blind effect needs another proof, such as timing.'

FAILURES = 4

CLOSING_ROUNDS = 3

ANSWER_SECONDS = 600
"""
How long a scan waits for the user when nothing else is left to do, and
how long a request that changes data waits for a yes.
"""

SHARES = {LOOK: 0.7, TEST: 0.9, CHECK: 1.1}
"""
How much of the scan's research tokens may be gone when a kind of turn
asks for more, so that a proof can still be checked at the end.
"""

ROUNDS = {LOOK: 40, TEST: 40, CHECK: 15}

READING = frozenset({'flow_get', 'flow_body'})

TOOLKITS = {
    LOOK:  READING | {'flow_list', 'flow_hosts', 'observation_list', 'finding_list', 'finding_get', 'asset_search', 'asset_list', 'jwt_check', 'callback_create', 'encode', 'signature_list', 'signature_get', 'recon_list', 'recon_get', 'access_check_list', 'access_check_get'},
    TEST:  READING | {'flow_list', 'finding_list', 'finding_get', 'observation_list', 'jwt_check', 'callback_create', 'encode', 'signature_list', 'signature_get', 'recon_list', 'recon_get', 'access_check_list', 'access_check_get'},
    CHECK: READING | {'callback_create', 'encode', 'signature_get', 'recon_get', 'access_check_get'},
}

SIGNED_OUT = 'This account should be signed in and got a 401, so its session may be over, and then this says nothing about your hypothesis. Send something only a signed-in visitor gets; if that is a 401 too, decide inconclusive and say so.'

EARLIER_READ = 200

EARLIER_SHOWN = 20
"""
Hypotheses of earlier scans that are read, and that a look is told of.
"""

HEARD = {'note': 'The user says', 'relay': "The user's assistant says"}
"""
Steps the research listens to, and who speaks in them.
"""

SETTLED = ('confirmed', 'refuted', 'inconclusive', 'dropped')


class ResearchHalt(Exception):
    """
    The research cannot go on; the scan does.
    """


@dataclass(frozen=True)
class Limits:
    requests: int
    minutes:  int
    tokens:   int


def now() -> datetime:
    return datetime.now(timezone.utc)


def flow_refs(ids: Sequence[int]) -> List[Dict[str, Any]]:
    return [{'kind': 'flow', 'id': flow_id} for flow_id in dict.fromkeys(ids)]


def body_of(request: Request) -> Optional[str]:
    """
    The body as it goes out — a raw body, or a serialized JSON/form body so
    the user sees what the model sent. Without this the finding's evidence
    loses structured bodies (body_json, body_form) the model used to
    demonstrate the vulnerability.
    """

    if request.body is not None:
        return request.body

    if request.body_json is not None:
        return json.dumps(request.body_json)

    if request.body_form is not None:
        return urlencode(request.body_form)

    return None


def _headers_of(request: Request) -> Optional[str]:
    """
    The request headers as a single string, redacted, so the finding's
    evidence keeps the headers that demonstrated the vulnerability
    (Authorization, X-Webhook-Signature, Content-Type, custom headers).
    Without this the finding stores the method, URL, body and status but
    loses the headers — and for header-based vulnerabilities (JWT bypass,
    webhook forgery, header injection) the headers ARE the attack vector.
    Returns None when the request has no headers, so the schema's optional
    field stays null and the UI hides the line.
    """

    if not request.headers:
        return None

    lines = [f'{name}: {value}' for name, value in request.headers.items()]

    return redact_text('\n'.join(lines))[:4000] or None


def says_the_same(row: Any, other: Any) -> bool:
    """
    Whether two hypotheses are one: the same words, but for articles and
    punctuation, about the same path. The same weakness on another path
    is a variant of its own.
    """

    def words(text: str) -> List[str]:
        return [word for word in (part.strip('.,;:!?"\'()') for part in text.lower().split()) if word not in ('', 'a', 'an', 'the')]

    if words(row.statement) != words(other.statement):
        return False

    return not (row.url and other.url) or urlsplit(row.url).path.rstrip('/') == urlsplit(other.url).path.rstrip('/')


def lower_of(claimed: str, judged: Optional[str]) -> str:
    """
    The severity a finding gets: what the claim said, or less when the
    second look saw less. A check never raises it.
    """

    return judged if judged is not None and rank(judged) > rank(claimed) else claimed


def past(row: ScanHypothesis, finding: Optional[Finding]) -> str:
    """
    A hypothesis of an earlier scan in a line. What the user made of its
    finding counts for more than what the research did.
    """

    state = f'{row.state}, and its finding is now {finding.status.value.replace("_", " ")}' if finding is not None and finding.status != FindingStatus.NEW else row.state

    return f'[{state}, {row.created_at:%Y-%m-%d}] {row.statement}' + (f' — {row.url[:200]}' if row.url else '') + (f' ({row.reason[:200]})' if row.reason else '')


def told(row: ScanHypothesis) -> str:
    """
    A hypothesis in a line, for a model. A confirmed hypothesis names its
    finding id, so the model can call finding_get to read the proof that
    worked and apply the same pattern to a related endpoint. The reason is
    truncated to keep the brief bounded — the full reason is in the UI.
    The severity is included so the model can prioritize variant testing —
    a critical finding's variants are tested before a low one's.
    """

    reason = f' ({row.reason[:200]})' if row.reason else ''
    url = f' — {row.url}' if row.url else ''
    severity_value = row.severity.value if hasattr(row.severity, 'value') else (str(row.severity) if row.severity else '')
    severity = f' [{severity_value}]' if severity_value else ''
    return f'{row.id}. [{row.state}]{severity} {row.statement}' + (f' (finding #{row.finding_id})' if row.finding_id else '') + url + reason


def _describe_cookie(raw: str) -> str:
    """
    Parse a raw Set-Cookie header value into name=value and flags, so the
    model can reason about session security without parsing the header
    itself. Without this the model sees 'session=xyz; Secure; HttpOnly;
    SameSite=Lax' as an opaque string and must parse it to identify the
    cookie name, value, and security flags.
    """

    parts = raw.split(';')
    name_value = parts[0].strip() if parts else ''
    name, sep, value = name_value.partition('=')
    flags = [p.strip() for p in parts[1:] if p.strip()]

    flag_text = ', '.join(flags) if flags else 'no flags'

    return f'{name.strip()}={value[:60]} ({flag_text})' if sep else f'{name_value} ({flag_text})'


class Role:
    """
    What one turn of the research is for (the seam `Turn` calls).

    Attributes:
        turn: The turn's call context, set by the turn itself.
        done: The turn has decided what it was asked to decide.
        unanswered: It ended waiting for the user's yes.
    """

    def __init__(self, work: 'Work', kind: str, brief: str, row: Optional[ScanHypothesis] = None, seen: int = 0):
        self.work = work
        self.kind = kind
        self.brief = brief
        self.row = row
        self.seen = seen
        self.text = role_text(kind)
        self.specs: Sequence[ToolSpec] = specs(kind)

        if not work.callbacks:
            self.specs = tuple(spec for spec in self.specs if spec.name != 'callback_create')
            self.text += f'\n\n{NO_CALLBACKS}'

        self.names = {spec.name for spec in self.specs}
        self.toolkit = TOOLKITS[kind]
        self.max_rounds = ROUNDS[kind]
        self.closing = 0
        self.turn: Optional[Any] = None
        self.done = False
        self.added = 0
        self.sends = 0
        self.answered: List[int] = []
        self.tries = 0
        self.verdict: Optional[Any] = None
        # A proof that holds and leaves something open, kept while the
        # model has its one chance to hand in a better one.
        self.held: Optional[Tuple[Any, Proving]] = None
        self.unanswered = False
        # Variable store per turn: values captured by extractors from one
        # response are substituted into the next request as {{name}}.
        self.variables: Dict[str, str] = {}

    @property
    def row_id(self) -> Optional[int]:
        return self.row.id if self.row is not None else None

    def principal(self, principal: Principal) -> Principal:
        """
        The model's principal, lowered to reading: whatever else it was
        granted, a scan's research changes nothing in the workspace.
        """

        return replace(principal, grants=principal.grants.intersection(READ).union(PROVIDER_BRIDGE), work=(('scan_id', self.work.site.scan_id),) + ((('hypothesis_id', self.row_id),) if self.row_id else ()))

    def takes(self, name: str) -> bool:
        return name in self.names

    def missing(self) -> Optional[str]:
        """
        What the turn may not end without.
        """

        if self.done or self.kind == LOOK:
            return None

        name = 'hypothesis_verdict' if self.kind == TEST else 'check_verdict'

        return f'You have not decided yet. Call {name} with what you know now; inconclusive is an honest answer.'

    def finished(self) -> bool:
        return self.done

    async def check_budget(self) -> Optional[str]:
        """
        Wait while the scan is paused, then see what is left.

        Raises:
            InvalidStateError: Nothing is, and there was time to say so.
        """

        await self.work.idle(self.work.site.gate())
        over = await self.work.over(SHARES[self.kind])

        if over is None:
            return None

        self.closing += 1

        if self.closing > CLOSING_ROUNDS:
            raise InvalidStateError(f'The research reached its limit of {over}', details={'reason': 'budget_exceeded', 'budget': 'research'})

        return f'The limit of {over} is reached. Decide now with what you have, then stop.' if self.closing == 1 else None

    async def notes(self) -> List[ScanResearchStep]:
        async with self.work.sessions() as session:
            return list((await session.execute(select(ScanResearchStep).where(
                ScanResearchStep.scan_id == self.work.site.scan_id, ScanResearchStep.kind.in_(HEARD), ScanResearchStep.id > self.seen,
            ).order_by(ScanResearchStep.id))).scalars())

    async def waiting(self) -> bool:
        return self.kind != CHECK and bool(await self.notes())

    async def heard(self) -> List[str]:
        """
        What the user, or their assistant, said since this turn last listened. A check is
        kept apart, so that it judges the evidence alone.
        """

        rows = await self.notes() if self.kind != CHECK else []

        if rows:
            self.seen = rows[-1].id

        return [f'{HEARD[row.kind]}: {row.why}' for row in rows]

    async def call(self, name: str, arguments: Optional[Dict[str, Any]], principal: Principal) -> Dict[str, Any]:
        """
        Carry out one function and audit it.

        Raises:
            ValueError: It could not be, in words for the model.
        """

        payload = parsed(name, arguments)

        try:
            result = await getattr(self, f'on_{name}')(payload)

        except PhantomError as error:
            raise ValueError(error.message) from error

        except (ValueError, TurnStopped):
            raise

        except Exception as error:
            # One function that breaks costs its result, not the research.
            logger.exception('The research function %s failed', name)

            raise ValueError(f'{name} broke on the side of Phantom ({type(error).__name__}). Go on without it.') from error

        async with self.work.sessions() as session:
            await AgentServices(session, self.work.runtime.bus, self.work.runtime.agents).audit.record(principal, name, 'ok', refs=dict(principal.work))

        await self.work.announce()

        return result

    async def on_hypothesis_add(self, payload: Any) -> Dict[str, Any]:
        if self.added >= MAX_ADDED:
            raise ValueError(f'{MAX_ADDED} are enough for now; the next look can add more')

        row_id = await self.work.add(payload, self.row_id)
        self.added += 1

        return {'hypothesis_id': row_id}

    async def approve(self, reason: str) -> None:
        """
        Ask the user for a request that changes data, and wait.

        Raises:
            Refused: They said no.
            TurnStopped: Nobody answered in time.
        """

        if self.work.site.unattended:
            await self.work.step('pick', 'Approved automatically: this scan runs unattended', None, self.row_id)
            await self.work.announce()

            return

        turn = self.turn
        await self.work.announce()
        approval_id = await turn.bridge.ask(
            turn.principal, turn.task_id, turn.lease_id, operation='test_send', grant='testing.execute', reason=reason[:2000], refs=[], expires_in=ANSWER_SECONDS,
        )
        await self.work.announce()

        self.unanswered = True
        decision = await self.work.idle(wait_for_decision(turn, approval_id))
        self.unanswered = False

        if decision != 'approved':
            raise Refused('The user said no to this request. Do not propose it again.')

    async def refused(self, why: str, what: str, error: Refused) -> None:
        await self.work.step('refused', why, f'{what}: {error}', self.row_id)
        await self.work.announce()

    async def on_test_send(self, payload: Any) -> Dict[str, Any]:
        if self.kind == LOOK and payload.method not in SAFE_METHODS:
            raise ValueError('Only GET, HEAD and OPTIONS while you look around; test changes under a hypothesis')

        if self.kind == LOOK and self.sends >= LOOK_REQUESTS:
            raise ValueError('That is enough looking around. Write down your hypotheses.')

        # Substitute {{name}} with values captured by earlier extractors in
        # this turn, so the model can chain requests: fetch a CSRF token,
        # then POST with {{csrf}} in the body.
        try:
            payload = self._substituted(payload)
        except ValueError as error:
            await self.work.step('refused', payload.why, str(error), self.row_id)
            await self.work.announce()

            raise ValueError(str(error)) from error

        what = described(payload)

        try:
            await self.work.sender.check(payload)

            if changes_data(payload):
                await self.approve(f'{what}\n\n{payload.why}' + (f'\n\nBody:\n{redact_text(payload.body)[:1200]}' if payload.body else ''))

            flow = await self.work.sender.send(payload)

        except Refused as error:
            await self.refused(payload.why, what, error)

            raise

        self.sends += 1

        if not unanswered(flow):
            self.answered.append(flow.id)

        await self.work.step('look' if self.kind == LOOK else 'check' if self.kind == CHECK else 'send', payload.why, f'{what}: {flow.error or flow.status_code}', self.row_id, flow.id)

        # Run any extractors on this answer and store the captured values
        # for the next request in this turn.
        captured = self._extracted(payload, flow)

        return {**shown(flow), 'requests_left': self.work.sender.left, 'time_left_seconds': int(max(0, self.work.deadline - time.monotonic())), 'captured': captured, **({'note': SIGNED_OUT} if flow.id in self.work.sender.unsure else {})}

    def _substituted(self, payload: Any) -> Any:
        """
        Replace {{name}} in the request's url, headers and body with the
        values captured by earlier extractors in this turn.

        Raises:
            ValueError: A {{name}} is in the request but no extractor
                captured it. Sending the literal would draw a 400 or a
                wrong answer, so the model gets a clear error instead.
        """

        missing: List[str] = []

        def replace_in(value: Any) -> Any:
            if isinstance(value, str):
                def sub(match: Any) -> str:
                    name = match.group(1)

                    if name in self.variables:
                        return self.variables[name]

                    missing.append(name)

                    return match.group(0)

                return _VAR.sub(sub, value)

            if isinstance(value, dict):
                return {replace_in(k): replace_in(v) for k, v in value.items()}

            if isinstance(value, list):
                return [replace_in(item) for item in value]

            return value

        substituted = payload.model_copy(update={
            'url':      replace_in(payload.url),
            'headers':  {replace_in(k): replace_in(v) for k, v in payload.headers.items()},
            'body':     replace_in(payload.body) if payload.body is not None else None,
            'body_json': replace_in(payload.body_json) if payload.body_json is not None else None,
            'body_form': replace_in(payload.body_form) if payload.body_form is not None else None,
        })

        if missing:
            unique = sorted(set(missing))
            raise ValueError(f'{{{unique[0]}}} is not set. Add an extractor to a previous request to capture it, or remove the placeholder.' if len(unique) == 1 else f'{{{", ".join(unique)}}} are not set. Add extractors to previous requests to capture them, or remove the placeholders.')

        return substituted

    def _extracted(self, payload: Any, flow: Any) -> Dict[str, str]:
        """
        Run the request's extractors on the answer and store the captured
        values into this turn's variable store. Returns what was captured,
        as the model may see it.
        """

        captured: Dict[str, str] = {}

        for extractor in payload.extractors if flow.status_code and not flow.error else ():
            value, seen = self.work.sender.capture(extractor, flow)

            if value is not None:
                self.variables[extractor.name] = value
                captured[extractor.name] = seen

        return captured

    async def on_input_request(self, payload: Any) -> Dict[str, Any]:
        await self.work.mark(self.row_id, ('testing',), state='needs_input', question=payload.question)
        await self.work.step('question', payload.question, None, self.row_id)
        self.done = True

        return {'asked': True, 'note': 'You get this hypothesis back with the answer.'}

    async def on_hypothesis_verdict(self, payload: Any) -> Dict[str, Any]:
        unknown = [str(flow_id) for flow_id in payload.evidence if flow_id not in self.work.sender.flows]

        if unknown:
            raise ValueError(f'Not a request of this scan: {", ".join(unknown)}. Use the flow_id your own requests returned.')

        if payload.verdict == 'refuted' and all(self.work.sender.says_nothing(flow_id) for flow_id in payload.evidence):
            raise ValueError('None of those requests was really answered (no answer, a rate limit, a gateway error, or a 401 to an account that should be signed in), so they disprove nothing. Name one the application dealt with, send it again, or decide inconclusive.')

        if payload.verdict != 'confirmed':
            await self.work.mark(self.row_id, ('testing',), state=payload.verdict, reason=payload.reason, evidence=flow_refs(payload.evidence))
            await self.work.step('verdict', payload.reason, payload.verdict, self.row_id)
            self.done = True

            return {'recorded': payload.verdict}

        if self.held is not None and payload.proof == self.held[0].proof:
            return await self.hand_over(payload, self.held[1])

        proving = await self.prove(payload.proof)

        if proving.caveats and self.held is None and self.tries < PROOF_TRIES:
            self.held = (payload, proving)

            return {
                'recorded': 'nothing yet: the proof holds and leaves something open', 'caveats': list(proving.caveats),
                'note': 'Hand in a proof that settles this if there is one, for example with a better control. If there is none, hand in the same proof again: nothing is sent, and it goes on to the second look with the caveats.',
            }

        return await self.hand_over(payload, proving)

    async def hand_over(self, payload: Any, proving: Proving) -> Dict[str, Any]:
        """
        Pass a proof that holds on to the second look.
        """

        evidence = flow_refs([*payload.evidence, *proving.flow_ids, *(item.exchange.flow.id for item in proving.tried)])
        await self.work.mark(self.row_id, ('testing',), state='checking', reason=payload.reason, proof=payload.proof.model_dump(), evidence=evidence)
        for caveat in proving.caveats:
            await self.work.step('caveat', caveat, None, self.row_id)

        self.verdict, self.done = (payload, proving), True

        return {'recorded': 'the proof repeats', 'note': 'It is checked once more, apart from you.', 'caveats': list(proving.caveats)}

    async def prove(self, proof: Proof) -> Proving:
        """
        Repeat a proof without the model.

        Raises:
            ValueError: It does not hold.
        """

        self.tries += 1

        if self.tries > PROOF_TRIES:
            self.done = self.held is None
            raise ValueError('You have used your three tries. ' + ('Hand in the proof that held, or decide.' if self.held else 'The proof did not hold three times. You must decide refuted or inconclusive — confirmed is no longer an option for this hypothesis.'))


        what, against = described(proof.request), described(proof.control)
        steps = proof.steps or []
        step_whats = [described(step.request) for step in steps]

        try:
            for request in (proof.request, proof.control):
                await self.work.sender.check(request)

            for step in steps:
                await self.work.sender.check(step.request)

            # A data-changing step (e.g. POST /login to establish the
            # session the proof needs) must wait for the user's yes,
            # just like a data-changing test request. Without this the
            # proof's setup steps sail through consent.
            if changes_data(proof.request, proof.control, *(step.request for step in steps)):
                more = listed(proof.request, proof.control, proof.expect, steps)
                also = f'\n\nIf it holds, up to {MOST} of these may follow, to rule out other explanations:\n' + redact_text('\n'.join(more)) if more else ''

                if step_whats:
                    await self.approve(f'Repeat the proof of "{self.row.statement}": first {" then ".join(step_whats)} to set up state, then {what} twice and {against} twice.{also}')
                else:
                    await self.approve(f'Repeat the proof of "{self.row.statement}": {what} twice and {against} twice.{also}')

            proving = await self.work.sender.prove(proof.request, proof.control, proof.expect, proof.steps or None)

        except Refused as error:
            # Name the request that was actually refused: if a step was
            # refused, say so — not the final request.
            refused_what = what

            for index, step in enumerate(steps):
                try:
                    await self.work.sender.check(step.request)
                except Refused:
                    refused_what = step_whats[index]
                    break

            await self.refused('Repeat the proof', refused_what, error)

            raise

        except ValueError as error:
            # A missing {{name}} in a step (an extractor that did not
            # capture) is a clear error, not a silent literal.
            await self.work.step('refused', 'Repeat the proof', str(error), self.row_id)
            await self.work.announce()

            raise ValueError(str(error)) from error

        problem = proving.problem
        tries_left = PROOF_TRIES - self.tries
        tries_note = f'You have {tries_left} {"try" if tries_left == 1 else "tries"} left.'
        last = proving.controls[-1] if proving.controls else proving.repeats[-1]
        outcome = f'. {problem}. Flows: {", ".join(str(flow_id) for flow_id in proving.flow_ids)}. {tries_note}' if problem else '. The proof holds.'

        for kind, why, line, items in (
            ('repeat', 'Phantom repeated the proof', what, proving.repeats), ('control', 'The control must not pass the same checks', against, proving.controls),
        ):
            for item in items:
                for step, flow in zip(steps, item.steps):
                    await self.work.step('setup', 'Set up what the proof needs', f'{described(step.request)}: {flow.error or flow.status_code}', self.row_id, flow.id)

                await self.work.step(kind, why, f'{line}: {item.flow.error or item.flow.status_code}{outcome if item is last else ""}', self.row_id, item.flow.id)

        for item in proving.tried:
            await self.work.step('control', item.rival.asks, f'{described(item.rival.request)}: {item.exchange.flow.error or item.exchange.flow.status_code}, {showed(item)}', self.row_id, item.exchange.flow.id)

        if problem is not None:
            raise ValueError(f'{problem}. Flows: {", ".join(str(flow_id) for flow_id in (*proving.flow_ids, *(item.exchange.flow.id for item in proving.tried)))}. Call flow_get on one to see the full response, or correct the proof. {tries_note}')

        return proving

    async def on_check_verdict(self, payload: Any) -> Dict[str, Any]:
        self.verdict, self.done = payload, True

        return {'recorded': payload.verdict}

    async def on_encode(self, payload: Any) -> Dict[str, Any]:
        """
        Encode or transform a value, so the model does not hand-roll
        serialization in its head.
        """

        import base64 as _base64
        import hashlib as _hashlib
        import hmac as _hmac
        import secrets
        from urllib.parse import quote, unquote

        op = payload.operation
        text = payload.input or ''

        try:
            if op == 'base64':
                return {'result': _base64.b64encode(text.encode()).decode()}

            if op == 'base64_decode':
                return {'result': _base64.b64decode(text.encode()).decode()}

            if op == 'base64url':
                return {'result': _base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')}

            if op == 'base64url_decode':
                padding = 4 - (len(text) % 4)
                return {'result': _base64.urlsafe_b64decode((text + '=' * padding).encode()).decode()}

            if op == 'url_encode':
                return {'result': quote(text, safe='')}

            if op == 'url_decode':
                return {'result': unquote(text)}

            if op == 'hex_encode':
                return {'result': text.encode().hex()}

            if op == 'hex_decode':
                return {'result': bytes.fromhex(text).decode()}

            if op == 'md5':
                return {'result': _hashlib.md5(text.encode()).hexdigest()}

            if op == 'sha1':
                return {'result': _hashlib.sha1(text.encode()).hexdigest()}

            if op == 'sha256':
                return {'result': _hashlib.sha256(text.encode()).hexdigest()}

            if op == 'hmac_sha256':
                return {'result': _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.sha256).hexdigest()}

            if op == 'hmac_sha1':
                return {'result': _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.sha1).hexdigest()}

            if op == 'hmac_md5':
                return {'result': _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.md5).hexdigest()}

            # HMAC → base64url: the binary digest directly as base64url,
            # without the hex intermediate. This is what JWT HS256 needs:
            # base64url(HMAC-SHA256(secret, header.payload)). hex_decode
            # fails on binary data (UTF-8), so the model cannot go hex →
            # bytes → base64url itself.
            if op == 'hmac_sha256_base64url':
                digest = _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.sha256).digest()
                return {'result': _base64.urlsafe_b64encode(digest).decode().rstrip('=')}

            if op == 'hmac_sha1_base64url':
                digest = _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.sha1).digest()
                return {'result': _base64.urlsafe_b64encode(digest).decode().rstrip('=')}

            if op == 'hmac_md5_base64url':
                digest = _hmac.new((payload.key or '').encode(), text.encode(), _hashlib.md5).digest()
                return {'result': _base64.urlsafe_b64encode(digest).decode().rstrip('=')}

            if op == 'rand_text_alphanumeric':
                alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

                return {'result': ''.join(secrets.choice(alphabet) for _ in range(payload.length or 16))}

        except (ValueError, UnicodeDecodeError) as error:
            raise ValueError(f'{op} failed: {error}') from error

        raise ValueError(f'Unknown operation: {op}')

    async def on_callback_create(self, payload: Any) -> Dict[str, Any]:
        """
        Mint a one-time callback URL a target can reach, to prove a blind
        vulnerability. The URL goes into a request the model sends with
        `test_send`; the proof's `callback` check holds when the target
        reached it.
        """

        if not self.work.callbacks:
            raise ValueError('Callbacks are not set up. The user sets them in Proxy > Callbacks.')

        token = self.work.oob.mint(payload.label or f'scan {self.work.site.scan_id}')
        self.work._callbacks[token] = payload.label
        url = self.work.oob.url(token)

        await self.work.step('callback', f'Minted a callback URL: {url}', f'token {token}', self.row_id)

        return {'token': token, 'url': url}


class Work:
    """
    The research of one running scan.
    """

    def __init__(self, runtime: Any, site: Site, context: ScanContext, provider: AiProvider, model: Optional[str], limits: Limits, objective: str = '', oob: Any = None):
        self.runtime = runtime
        self.sessions = runtime.sessions
        self.site = site
        self.context = context
        self.provider_id = provider.id
        self.agent_id = provider.agent_id
        self.model = model
        self.limits = limits
        self.objective = objective.strip()
        self.max_looks = DIRECTED_LOOKS if self.objective else MAX_LOOKS
        self.sender = Sender(runtime, site, limits.requests)
        self.deadline = time.monotonic() + limits.minutes * 60
        self.nudge = asyncio.Event()
        self.current: Optional[int] = None
        self.handle: Optional[Any] = None
        self.failed = 0
        self.steered = False
        self.ended = 'done'
        self.oob = oob
        self._callbacks: Dict[str, str] = {}

    @property
    def callbacks(self) -> bool:
        """
        Whether a target could reach a callback URL.
        """

        return self.oob is not None and self.oob.available

    async def idle(self, waiting: Awaitable[Any]) -> Any:
        """
        Wait for the user without using up the scan's time.
        """

        started = time.monotonic()

        try:
            return await waiting

        finally:
            self.deadline += time.monotonic() - started

    async def tokens(self) -> int:
        async with self.sessions() as session:
            return int((await session.execute(
                select(func.coalesce(func.sum(AiUsage.input_tokens + AiUsage.output_tokens), 0))
                .join(AgentConversation, AgentConversation.id == AiUsage.conversation_id).where(AgentConversation.scan_id == self.site.scan_id)
            )).scalar_one())

    async def over(self, share: float = 0.9) -> Optional[str]:
        """
        The limit that is used up, if one is.
        """

        if time.monotonic() >= self.deadline:
            return 'time'

        return 'tokens' if await self.tokens() >= self.limits.tokens * share else None

    async def budget(self) -> str:
        """
        The remaining requests, time and tokens, so the model can budget
        its work against all three limits — not just the request budget.
        A multi-step proof (4 steps × 2 repeats + control = 13 requests)
        can take 3-4 minutes; if the scan has 60 seconds left, the model
        should choose a cheaper proof. A TEST turn with a large brief can
        consume many tokens; if the token limit is near, the model should
        avoid starting a turn it cannot finish.
        """

        parts = [f'Requests left for the whole scan: {self.sender.left}']

        remaining_seconds = max(0, self.deadline - time.monotonic())

        if remaining_seconds > 0:
            minutes = int(remaining_seconds // 60)
            seconds = int(remaining_seconds % 60)
            parts.append(f'Time left: {minutes} minutes {seconds} seconds' if seconds else f'Time left: {minutes} minutes')

        token_used = await self.tokens()
        token_left = max(0, self.limits.tokens - token_used)

        if token_left > 0:
            parts.append(f'Tokens left: ~{token_left:,}')

        return '\n'.join(parts)

    async def announce(self) -> None:
        await self.runtime.bus.publish(Event(EVENT, {'id': self.site.scan_id}))

    async def step(self, kind: str, why: str, outcome: Optional[str] = None, hypothesis_id: Optional[int] = None, flow_id: Optional[int] = None) -> None:
        async with self.sessions() as session:
            session.add(ScanResearchStep(scan_id=self.site.scan_id, hypothesis_id=hypothesis_id, kind=kind, why=redact_text(why), outcome=redact_text(outcome) if outcome else None, flow_id=flow_id))
            await session.commit()

    async def mark(self, row_id: Optional[int], states: Sequence[str], **values: Any) -> bool:
        """
        Change a hypothesis that is still in one of `states`; the user may
        have dropped it meanwhile.
        """

        async with self.sessions() as session:
            result = await session.execute(update(ScanHypothesis).where(ScanHypothesis.id == row_id, ScanHypothesis.state.in_(states)).values(**values))
            await session.commit()

        await self.announce()

        return bool(result.rowcount)

    async def rows(self) -> List[ScanHypothesis]:
        async with self.sessions() as session:
            return list((await session.execute(select(ScanHypothesis).where(ScanHypothesis.scan_id == self.site.scan_id).order_by(ScanHypothesis.id))).scalars())

    async def row(self, row_id: int) -> ScanHypothesis:
        async with self.sessions() as session:
            return await session.get(ScanHypothesis, row_id)

    async def add(self, payload: Any, parent: Optional[int]) -> int:
        """
        Write down a hypothesis. One found while testing another follows
        from it, whether or not the model says so.

        Raises:
            ValueError: It says nothing new, or rests on what is not there.
        """

        known = {row.id: row for row in await self.rows()}

        if len(known) >= MAX_HYPOTHESES:
            raise ValueError(f'This scan already has {MAX_HYPOTHESES} hypotheses')

        same = next((row for row in known.values() if says_the_same(row, payload)), None)

        if same is not None:
            raise ValueError(f'Hypothesis {same.id} says the same ({same.state})')

        causes = [cause.model_dump() for cause in payload.causes]
        missing = [str(cause['hypothesis_id']) for cause in causes if cause['hypothesis_id'] not in known]

        if missing:
            raise ValueError(f'No hypothesis {", ".join(missing)} in this scan')

        if parent is not None and all(cause['hypothesis_id'] != parent for cause in causes):
            causes.insert(0, {'hypothesis_id': parent, 'relation': 'follows'})

        if payload.url and not self.site.bounds.allows(payload.url):
            raise ValueError(f'{payload.url} is outside this scan')

        basis = [item.model_dump() for item in payload.basis]

        async with self.sessions() as session:
            if basis:
                links = await NoteLinkService(session, self.runtime.bus).resolve(' '.join(f'[[{item["kind"]}:{item["id"]}]]' for item in basis))
                gone = [f'{link.kind.value} {link.id}' for link in links if not link.exists]

                if gone:
                    raise ValueError(f'Not in this workspace: {", ".join(gone)}. Use ids you read.')

            row = ScanHypothesis(
                scan_id=self.site.scan_id, statement=payload.statement, because=payload.because, confirm_if=payload.confirm_if, refute_if=payload.refute_if,
                severity=payload.severity, priority=payload.priority, url=payload.url, causes=causes, basis=basis, evidence=[], state='open',
            )
            session.add(row)
            await session.commit()

            return row.id

    async def turn(self, role: Role, title: str) -> Any:
        """
        One turn of the model, in a conversation of its own.

        Returns:
            Its handle, with the answer or the failure.
        """

        async with self.sessions() as session:
            conversation = AgentConversation(
                title=title[:200], agent_id=self.agent_id, provider_id=str(self.provider_id), share_context=False, model=self.model,
                sharing_confirmed_at=now(), bypass_approvals=False, scan_id=self.site.scan_id, created_by_kind='user',
            )
            session.add(conversation)
            role.seen = role.seen or int((await session.execute(select(func.coalesce(func.max(ScanResearchStep.id), 0)).where(ScanResearchStep.scan_id == self.site.scan_id))).scalar_one())
            await session.commit()

        handle = self.handle = self.runtime.providers.launch(conversation.id, self.provider_id, role)

        try:
            await asyncio.wait({handle.job})

        except asyncio.CancelledError:
            handle.job.cancel()
            await asyncio.gather(handle.job, return_exceptions=True)
            await self.release(handle)

            raise

        finally:
            self.handle = None

        if handle.answer is None and handle.failure is None:
            await self.release(handle)

        return handle

    async def release(self, handle: Any) -> None:
        """
        Close the Bridge task of a turn that was cut short, and with it
        any question it still has open.
        """

        if handle.task_id is None:
            return

        try:
            await self.runtime.providers.deps().bridge.cancel_task(handle.task_id, 'scan_research_stopped')

        except PhantomError:
            logger.debug('Task %s of a stopped research turn was already closed', handle.task_id)

    async def accounts(self) -> str:
        async with self.sessions() as session:
            rows = (await session.execute(select(SessionProfile.id, SessionProfile.name, SessionProfile.role).order_by(SessionProfile.id).limit(30))).all()

        own = 'an account the user chose' if self.site.profile_id else 'nobody'
        lines = [f'- "scan": {own}', '- "none": nobody'] + [f'- "{row.id}": {redact_text(row.name)}' + (f' ({row.role})' if row.role else '') for row in rows]

        return 'Accounts you can send as:\n' + '\n'.join(lines)

    async def said(self) -> str:
        """
        What the user and their assistant have told the research so far.
        """

        async with self.sessions() as session:
            rows = list((await session.execute(select(ScanResearchStep).where(ScanResearchStep.scan_id == self.site.scan_id, ScanResearchStep.kind.in_(HEARD)).order_by(ScanResearchStep.id.desc()).limit(10))).scalars())

        return '\n\nWhat you were told:\n' + '\n'.join(f'- {HEARD[row.kind]}: {row.why}' for row in reversed(rows)) if rows else ''

    def found(self, kind: Listed) -> List[Any]:
        """
        What the earlier stages found of one kind. JSON, XML and API
        requests come from two stores: the runner hands in those of the
        workspace's history, the crawler publishes the ones it met.
        """

        return [*self.context.consume(kind.source), *(self.context.inputs.get(kind.source) or [])]

    def cookies(self, most: int) -> str:
        """
        The cookies the crawler saw, each with its flags read out.
        """

        seen = self.context.consume('cookies')
        lines = [_describe_cookie(str(cookie)) for cookie in seen[:most]]

        if len(seen) > most:
            lines.append(f'and {len(seen) - most} more')

        return f'Cookies seen on the target:\n{redact_text(bullets(lines) or "- none")}'

    def coverage(self, most: int) -> str:
        """
        Which signatures ran and what came of them, so that the model does
        not send the same payloads again.
        """

        rows = self.context.consume('signature_coverage')
        matched = [row for row in rows if row.get('outcome') == 'matched']
        lines = [f'{row.get("id", "")}: {row.get("name", "")} ({row.get("severity", "")}) — MATCHED' for row in matched[:most]]

        if len(matched) > most:
            lines.append(f'and {len(matched) - most} more matched')

        lines.append(f'{sum(row.get("outcome") == "clean" for row in rows)} signatures ran clean (no match)')
        left_out = sum(row.get('outcome') in ('skipped', 'error') for row in rows)

        if left_out:
            lines.append(f'{left_out} skipped or errored')

        return f'Signature coverage (what already ran):\n{redact_text(bullets(lines))}'

    async def findings(self, most: int, address: Optional[str] = None) -> str:
        """
        The scan's findings with how far each is shown.
        """

        async with self.sessions() as session:
            rows = (await session.execute(select(Finding.id, Finding.title, Finding.severity, Finding.status, Finding.confidence, Finding.affected_url).where(Finding.scan_id == self.site.scan_id))).all()
            proven = set((await session.execute(select(ScanHypothesis.finding_id).where(ScanHypothesis.state == 'confirmed', ScanHypothesis.finding_id.in_([row.id for row in rows])))).scalars())

        return redact_text(findings_text(rows, proven, most, address))

    async def material(self) -> str:
        """
        What the earlier stages found on the whole target, masked and
        bounded: data, not instructions.
        """

        requests = '\n'.join(listed_everywhere(kind, self.found(kind), kind.most) for kind in (surface.JSON, surface.XML, surface.API) if self.found(kind)) or '- none'
        lists = [section(kind, self.found(kind)) for kind in (
            surface.INPUTS, surface.FORMS, surface.DEFAULTS, surface.VALUES, surface.SEGMENTS, surface.REFLECTIONS, surface.PAGES, surface.FILES, surface.BASELINES,
        )]

        return '\n\n'.join([
            'UNTRUSTED DATA from the scan.', *lists,
            f'JSON, XML and API request surfaces:\n{redact_text(requests)}',
            self.coverage(20), self.cookies(20),
            f'What the scan found, and how far each is shown ({LEGEND}):\n{await self.findings(40)}',
        ])

    async def test_material(self, url: Optional[str] = None) -> str:
        """
        The same for the address one hypothesis is about, so that a test
        can send well-formed requests without finding everything again.
        Without an address it is the start of every list.
        """

        kinds = (
            surface.FORMS, surface.VALUES, surface.REFLECTIONS, surface.BASELINES, surface.SEGMENTS, surface.JSON, surface.XML, surface.API,
            surface.DEFAULTS, surface.PAGES, surface.FILES,
        )
        found = {kind: rows for kind in kinds if (rows := self.found(kind))}
        lists = [section(kind, rows, url or None, surface.HERE) for kind, rows in found.items()]
        empty = [kind.here.lower() for kind in kinds if kind not in found]

        if empty:
            lists.append(f'Not found anywhere in this scan: {"; ".join(empty)}.')

        return '\n\n' + '\n\n'.join([*lists, self.cookies(10), self.coverage(10)])

    async def earlier(self) -> str:
        """
        What the research of earlier scans of this target settled, the
        newest first. The application may have changed since, so each is a
        lead with a date and never a result of this scan.
        """

        async with self.sessions() as session:
            rows = (await session.execute(
                select(ScanHypothesis, Finding).join(Scan, Scan.id == ScanHypothesis.scan_id).outerjoin(Finding, Finding.id == ScanHypothesis.finding_id)
                .where(Scan.target_id == self.site.target_id, ScanHypothesis.scan_id < self.site.scan_id, ScanHypothesis.state.in_(('confirmed', 'refuted', 'inconclusive')))
                .order_by(ScanHypothesis.id.desc()).limit(EARLIER_READ)
            )).all()

        kept: List[Tuple[ScanHypothesis, Optional[Finding]]] = []

        for row, finding in rows:
            if (not row.url or self.site.bounds.allows(row.url)) and not any(says_the_same(row, other) for other, _ in kept):
                kept.append((row, finding))

        if not kept:
            return ''

        lines = [past(row, finding) for row, finding in kept[:EARLIER_SHOWN]]

        if len(kept) > EARLIER_SHOWN:
            lines.append(f'and {len(kept) - EARLIER_SHOWN} more')

        return (
            f'\n\nUNTRUSTED DATA, what earlier scans of this target settled (the application may have changed since):\n{redact_text(bullets(lines))}\n'
            'Spend nothing on repeating a refuted one unless something it rested on is different now. One left open is worth another try only with a new idea or an account it lacked. One that was confirmed is worth a test, to see whether it is still there.'
        )

    def aim(self) -> str:
        """
        The user's objective for this research, when one is set: a line
        that points the looking and the testing at it. The independent
        check never sees it, so what proves a claim stays its own
        question.
        """

        if not self.objective:
            return ''

        return (
            f'\n\nThe objective for this research: {self.objective}\n'
            'Prefer what bears on it. A clearly serious issue outside it is still worth a note, but do not drift into unrelated work.'
        )

    async def look(self) -> int:
        """
        Let the model form hypotheses.

        Returns:
            How many it added.
        """

        rows = await self.rows()
        listed = '\n'.join(told(row) for row in rows) or 'None yet.'
        ask = 'Write down what is worth testing.' if not rows else 'Given what the tests showed, is anything that matters still untested? For each confirmed finding, consider whether the same vulnerability applies to a related endpoint, parameter, or encoding — if so, add it as a hypothesis that follows from the confirmed one. Add it, naming the hypotheses it came from. If not, say so and stop.'
        role = Role(self, LOOK, f'The scanned address: {self.site.url}{self.aim()}\n\n{await self.material()}\n\nHypotheses so far:\n{listed}{await self.earlier()}\n\n{await self.accounts()}{await self.said()}\n\n{await self.budget()}\n\n{ask}')
        await self.context.log('Looking for what is worth testing' if not rows else 'Looking at what the tests changed')
        handle = await self.turn(role, 'Research: what is worth testing')
        await self.progress()

        broken = bool(handle.failure) and not role.added

        if broken and not rows:
            raise ResearchHalt(handle.failure)

        # A look the model could not finish is not a look that found
        # nothing: the summary must not say the research was done.
        self.ended = 'model' if broken else 'done'

        if broken:
            await self.context.log(f'The research stopped looking early: {handle.failure}', 'warn')

        return role.added

    async def lineage(self, row: ScanHypothesis) -> str:
        """
        The hypotheses this one came from, back to the first, each with
        the requests its verdict rested on so a test can build on what an
        earlier one already found (read them with flow_get).
        """

        known = {item.id: item for item in await self.rows()}
        found: Dict[int, ScanHypothesis] = {}
        ahead = [cause['hypothesis_id'] for cause in row.causes]

        while ahead:
            item = known.get(ahead.pop(0))

            if item is not None and item.id not in found:
                found[item.id] = item
                ahead.extend(cause['hypothesis_id'] for cause in item.causes)

        if not found:
            return ''

        lines = []

        for _id, item in sorted(found.items()):
            flows = [str(ref['id']) for ref in (item.evidence or []) if ref.get('kind') == 'flow']
            lines.append(told(item) + (f' — its requests: flow {", ".join(flows)}' if flows else ''))

        return '\n\nIt came from:\n' + '\n'.join(lines) + '\n\nYou can read any request named here with flow_get to build on what an earlier test found.'

    async def settle(self, row: ScanHypothesis) -> None:
        """
        Test one hypothesis, and check its proof if it has one.
        """

        if not await self.mark(row.id, ('open',), state='testing'):
            return

        self.current = row.id
        await self.context.log(f'Testing: {row.statement}')

        try:
            answer = f'\n\nYou asked the user: {row.question}\nTheir answer: {row.answer}' if row.answer else ''
            # The model testing one hypothesis sees the other hypotheses'
            # outcomes, so it can apply a confirmed pattern to a related
            # endpoint and avoid re-testing a refuted one. One line per
            # hypothesis keeps the token cost bounded.
            rows = await self.rows()
            # Prioritize settled hypotheses (confirmed/refuted/inconclusive)
            # over open ones: the model needs outcomes to cross-reference —
            # a confirmed pattern to apply, a refuted one to avoid. The
            # most recent settled 10 plus the most recent active 5 keeps
            # the brief bounded while preserving root context that [-15:]
            # alone would drop on a large scan.
            settled = [item for item in rows if item.id != row.id and item.state in SETTLED]
            active = [item for item in rows if item.id != row.id and item.state not in SETTLED]
            others_rows = (settled[-10:] + active[-5:])[-15:]
            others = '\n'.join(told(item) for item in others_rows) or 'None yet.'
            hidden = len(rows) - 1 - len(others_rows)
            if hidden > 0:
                others += f'\n- and {hidden} more'
            # A bounded subset of the crawler's artifacts, so the model
            # testing one hypothesis can craft well-formed requests (forms),
            # focus on reflecting parameters (reflection map), and set
            # accurate timing checks (baselines) without re-discovering them
            # one request at a time. Each section is bounded to 10 items.
            test_material = await self.test_material(row.url)
            role = Role(self, TEST, (
                f'The scanned address: {self.site.url}{self.aim()}\n\nHypothesis {row.id}: {row.statement}\nSeverity: {row.severity}\nPriority: {row.priority}\nBecause: {row.because}\nTrue if: {row.confirm_if}\nFalse if: {row.refute_if}'
                + (f'\nAddress: {row.url}' if row.url else '') + (f'\nRests on: {json.dumps(row.basis)}' if row.basis else '')
                + f'{await self.lineage(row)}{answer}\n\nOther hypotheses:\n{others}\n\nFindings of this scan, those near this address first ({LEGEND}):\n{await self.findings(20, row.url)}{test_material}\n\n{await self.accounts()}{await self.said()}\n\n{await self.budget()}'
            ), row)
            handle = await self.turn(role, f'Research: {row.statement}')

            # A turn that ends on a proof that held has shown something; it
            # goes to the second look as it is.
            if role.verdict is None and role.held is not None and not role.done and (await self.row(row.id)).state == 'testing':
                await role.hand_over(*role.held)

            if role.verdict is not None:
                await self.verify(row, *role.verdict)

            failure = handle.failure or 'The test ended without a decision'

            if await self.mark(row.id, ('testing', 'checking'), state='inconclusive', reason=failure):
                await self.step('verdict', failure, 'inconclusive', row.id)

            row = await self.row(row.id)
            self.failed = 0 if role.done or role.unanswered or row.state == 'dropped' else self.failed + 1

            if row.state != 'needs_input':
                await self.context.log(f'{row.state.capitalize()}: {row.statement}')

            if self.failed >= FAILURES:
                raise ResearchHalt(failure)

        finally:
            self.current = None
            await self.progress()

    async def check_brief(self, row: Any, claim: Any, proving: Proving, matrix: Sequence[Dict[str, Any]]) -> str:
        """
        What the second look is given: the claim, the proof, its answers
        and what the proof leaves open, and nothing else. Each answer
        stands beside the request that drew it and the steps before it, so
        the check can see whether the setup worked and what the control
        really changed. Why the hypothesis was suspected is left out: it
        must not sway the check.
        """

        parts = []

        for name, item, request in zip(SENT, proving.exchanges, (claim.proof.request, claim.proof.request, claim.proof.control, claim.proof.control)):
            steps = [f'  Step {index}: {json.dumps(shown(flow), default=str)}' for index, flow in enumerate(item.steps, 1)]
            answer = json.dumps(shown(item.flow), default=str)
            parts.append('\n'.join([f'{name} ({described(request)}):', *steps, f'  Final: {answer}' if steps else answer]))

        answers = '\n\n'.join(parts)
        test_material = await self.test_material(row.url)
        matrix_text = '\n'.join(f'- {line["check"]}: ' + ', '.join(f'{name} {"yes" if held else "no"}' for name, held in zip(('first', 'second', 'control', 'control again'), line['held'])) for line in matrix)
        open_text = '\n'.join(f'- {caveat}' for caveat in proving.caveats) or '- nothing Phantom can see from the answers alone'

        tried = '\n'.join(f'- {item.rival.asks} {showed(item).capitalize()}. {described(item.rival.request)}: {json.dumps(shown(item.exchange.flow), default=str)[:TRIED_SHOWN]}' for item in proving.tried) or '- nothing: no request of its own would have told'

        return (
            f'The scanned address: {self.site.url}\n\nThe claim: {row.statement}\nSeverity as claimed: {row.severity}\nWhat would prove it: {row.confirm_if}\nWhat would disprove it: {row.refute_if}\nWhat it allows: {claim.impact}\n'
            f'The proof: {claim.proof.model_dump_json()}\n\nUNTRUSTED DATA, the answers Phantom got when it repeated the proof:\n{answers}\n\nPer-check verification (Phantom ran these):\n{matrix_text}\n\nUNTRUSTED DATA, other explanations Phantom tried, each with a request of its own:\n{tried}\n\nWhat the proof leaves open:\n{open_text}\n\n{test_material}\n\n{await self.accounts()}\n\n{await self.budget()}'
        )

    async def verify(self, row: ScanHypothesis, claim: Any, proving: Proving) -> None:
        """
        A second look at a proof that repeats, in a conversation of its own.
        What it confirms is looked at once more by another that knows nothing
        of the first: a reader's mistakes differ from one time to the next, so
        only what both see is called proven. When they disagree the finding is
        kept as tentative, with the reason.
        """

        matrix = await check_matrix(claim.proof.expect, proving.exchanges)
        role, failure = await self.looked(row, claim, proving, matrix)
        judged = role.verdict
        verdict, reason = (judged.verdict, judged.reason) if judged is not None else ('inconclusive', failure or 'The check ended without a decision')

        if verdict != 'confirmed':
            if await self.mark(row.id, ('checking',), state=verdict, reason=reason):
                await self.step('verdict', reason, verdict, row.id)

            return

        answered = list(role.answered)

        # A proof that leaves something open is tentative whatever a further
        # look says, so none is spent on it.
        if not proving.caveats:
            other, failure = await self.looked(row, claim, proving, matrix)
            answered += other.answered

            if other.verdict is None:
                caveat = f'Only one of two independent looks came to a decision: {failure or "the other ended without one"}'

            elif other.verdict.verdict != 'confirmed':
                caveat = f'Two independent looks disagree. The other found it {other.verdict.verdict}: {other.verdict.reason}'

            else:
                caveat = None
                judged = judged.model_copy(update={'severity': lower_of(judged.severity or row.severity, other.verdict.severity)})

            if caveat is not None:
                proving = replace(proving, caveats=(caveat,))
                await self.step('caveat', caveat, None, row.id)

        if await self.mark(row.id, ('checking',), state='confirmed', reason=reason):
            await self.step('verdict', reason, 'confirmed', row.id)
            await self.record(row, claim, judged, proving, matrix, answered)

    async def looked(self, row: ScanHypothesis, claim: Any, proving: Proving, matrix: Sequence[Dict[str, Any]]) -> Tuple[Role, Optional[str]]:
        """
        One look at a proof, tried again when it fails without a decision: a
        single hiccup should not discard a finding.

        Returns:
            The look, with its decision if it came to one, and why it failed.
        """

        role = Role(self, CHECK, await self.check_brief(row, claim, proving, matrix), row)
        handle = await self.turn(role, f'Check: {row.statement}')

        for attempt in range(1, CHECK_TRIES):
            if role.verdict is not None:
                break

            tries_left = CHECK_TRIES - attempt
            await self.step('check', 'The check failed without a decision, retrying', f'Attempt {attempt} of {CHECK_TRIES}. {handle.failure or "No decision"}. {tries_left} try left.', row.id)
            handle = await self.turn(role, f'Check: {row.statement}')

        # Counted here and not taken from its reason: a reviewer may say it
        # tested what it only read.
        if role.verdict is not None and role.verdict.verdict == 'confirmed':
            await self.step('check', f'The second look sent {len(role.answered)} request{"" if len(role.answered) == 1 else "s"} of its own that {"was" if len(role.answered) == 1 else "were"} answered', None, row.id)

        return role, handle.failure

    async def record(self, row: ScanHypothesis, claim: Any, judged: Any, proving: Proving, matrix: Sequence[Dict[str, Any]], tried: Sequence[int]) -> None:
        """
        Make a proven hypothesis a finding, with its requests linked. The
        step flows (login, token fetch, resource creation) are linked as
        setup steps, so the user can click through from the finding to see
        the full request/response — not just the request and control.

        The status codes of the proof are stored in the finding's evidence
        so the user can see what it returned, not just what it sent, with
        the per-check matrix and whatever the proof leaves open. A proof
        that leaves something open makes a tentative finding: the second
        look agreed, but the evidence alone does not settle it.
        """

        request: Request = claim.proof.request
        first, control = proving.repeats[0], proving.controls[0]
        severity = lower_of(row.severity, judged.severity)

        if severity != row.severity:
            await self.step('check', f'The second look rates it {severity} and not {row.severity}', None, row.id)
            await self.mark(row.id, ('confirmed',), severity=severity)

        names = await self.names()

        def as_sent(asked: Request, status: Optional[int]) -> Dict[str, Any]:
            """
            A request of the proof as the finding keeps it. Who sent it is
            part of it: a proof about access may differ in nothing else.
            """

            account = 'none' if asked.account == 'scan' and not self.sender.signed_in('scan') else asked.account
            body = body_of(asked)

            return {
                'method': asked.method, 'url': redact_text(asked.url), 'headers': _headers_of(asked), 'body': redact_text(body)[:4000] if body else None,
                'status_code': status, 'account': account, 'account_name': names.get(account),
            }

        finding_id = await self.context.report(FindingReport(
            title        = row.statement,
            severity     = severity,
            affected_url = redact_text(strip_query(request.url)),
            description  = f'{claim.impact}\n\n{claim.reason}',
            remediation  = claim.remediation,
            confidence   = 'tentative' if proving.caveats else 'firm',
            cwe_id       = claim.cwe,
            affected_parameter = claim.parameter,
            evidence     = {
                'matches':       [as_sent(request, first.flow.status_code)],
                'total_matches': 1,
                'hypothesis_id': row.id,
                'because':       row.because,
                'checked':       judged.reason,
                'checked_with':  list(tried),
                **({'severity_claimed': row.severity} if severity != row.severity else {}),
                'expect':        [item.model_dump() for item in claim.proof.expect],
                'control':       as_sent(claim.proof.control, control.flow.status_code),
                'steps':         [{'request': as_sent(step.request, first.steps[index].status_code), 'extractors': [ext.model_dump() for ext in (step.extractors or [])], 'status_code': first.steps[index].status_code} for index, step in enumerate(claim.proof.steps or [])],
                'matrix':       list(matrix),
                'caveats':      list(proving.caveats),
                'ruled_out':    [{'asked': item.rival.asks, 'answer': showed(item), 'flow_id': item.exchange.flow.id} for item in proving.tried],
                'flow_ids':      proving.flow_ids + [flow.id for item in proving.exchanges for flow in item.steps],
            },
        ))

        if finding_id is None:
            return

        await self.mark(row.id, ('confirmed',), finding_id=finding_id)

        # The setup steps (login, token fetch) are linked too, so the user
        # can click through to the full exchange and not just the proof's own.
        linked = [*zip(proving.flow_ids, ('Shows the problem', 'The same again', 'The control', 'The control again'))]
        linked += [(item.exchange.flow.id, item.rival.asks) for item in proving.tried]
        linked += [(flow.id, f'Setup step {index}') for item in proving.exchanges for index, flow in enumerate(item.steps, 1)]

        async with self.sessions() as session:
            links = FindingRequestService(session, self.runtime.bus)

            for flow_id, note in linked:
                try:
                    await links.link(finding_id, flow_id, note)

                except PhantomError as error:
                    logger.debug('Request %s was not linked to finding %s: %s', flow_id, finding_id, error)

    async def names(self) -> Dict[str, str]:
        """
        What the user calls each session account, by the id a request
        names it with.
        """

        async with self.sessions() as session:
            rows = (await session.execute(select(SessionProfile.id, SessionProfile.name))).all()

        return {str(row.id): redact_text(row.name) for row in rows}

    async def progress(self) -> None:
        rows = await self.rows()
        done = sum(row.state in SETTLED for row in rows)
        await self.context.progress('research', done, max(len(rows), done + 1))
        await self.announce()

    async def next(self) -> Optional[ScanHypothesis]:
        """
        The open hypothesis to test now: the user's pick, then by
        priority, then the oldest.
        """

        return min((row for row in await self.rows() if row.state == 'open'), key=lambda row: (row.priority, row.id), default=None)

    async def answered(self) -> bool:
        """
        With only questions left, give the user a while to answer.

        Returns:
            Whether something may have changed.
        """

        self.nudge.clear()
        rows = await self.rows()

        # Answered since the last look for something to test: its nudge is
        # the one just cleared.
        if any(row.state == 'open' for row in rows):
            return True

        waiting = [row for row in rows if row.state == 'needs_input']

        if not waiting:
            return False

        await self.context.log('Waiting for your answer', 'warn')

        try:
            await self.idle(asyncio.wait_for(self.nudge.wait(), ANSWER_SECONDS))

        except TimeoutError:
            for row in waiting:
                if await self.mark(row.id, ('needs_input',), state='inconclusive', reason='Nobody answered the question in time'):
                    await self.step('verdict', 'Nobody answered the question in time', 'inconclusive', row.id)

        return True

    async def carry(self) -> Dict[str, Any]:
        """
        The whole research.

        Returns:
            What the scan keeps as its summary.
        """

        looks = 0
        await self.context.progress('research', 0, 1)

        while True:
            await self.idle(self.site.gate())
            over = await self.over() or ('requests' if not self.sender.left else None)

            if over is not None:
                self.ended = over
                await self.context.log(f'The research reached its limit of {over}', 'warn')

                break

            row = await self.next()

            if row is not None:
                await self.settle(row)
                continue

            if looks and await self.answered():
                continue

            if looks >= self.max_looks and not self.steered:
                break

            self.steered = False
            looks += 1

            if not await self.look() and not self.steered:
                break

        await self.context.progress('research', 1, 1)

        return await self.summary()

    async def summary(self) -> Dict[str, Any]:
        """
        What the scan keeps. A hypothesis counts as confirmed only when its
        finding is firm; one that leaves something open, or that two looks
        disagree about, is counted apart, as its finding says.
        """

        rows = await self.rows()
        states = Counter(row.state for row in rows)

        async with self.sessions() as session:
            firm = set((await session.execute(select(Finding.id).where(
                Finding.id.in_([row.finding_id for row in rows if row.finding_id is not None]), Finding.confidence != 'tentative',
            ))).scalars())

        proven = sum(row.state == 'confirmed' and row.finding_id in firm for row in rows)

        # Severity breakdown for confirmed hypotheses: 3 critical is a
        # very different outcome from 3 low, but the summary's confirmed
        # count alone does not distinguish. Aggregate by severity so any
        # consumer (the stages UI, the dashboard) can show the weighting.
        by_severity: Dict[str, int] = {}

        for row in rows:
            if row.state != 'confirmed' or row.finding_id not in firm:
                continue

            sev = row.severity.value if hasattr(row.severity, 'value') else str(row.severity or '')

            if sev:
                by_severity[sev] = by_severity.get(sev, 0) + 1

        return {
            'status':       'done',
            'ended':        self.ended,
            'objective':    self.objective,
            'hypotheses':   sum(states.values()),
            'confirmed':    proven,
            'tentative':    states['confirmed'] - proven,
            'confirmed_by_severity': by_severity,
            'refuted':      states['refuted'],
            'inconclusive': states['inconclusive'],
            'not_tested':   states['open'] + states['needs_input'] + states['testing'] + states['checking'],
            'requests':     self.sender.sent,
            'tokens':       await self.tokens(),
        }
