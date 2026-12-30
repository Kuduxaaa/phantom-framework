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
from app.core.research.functions import CHECK, LOOK, MAX_ADDED, SAFE_METHODS, TEST, Proof, Request, parsed, specs
from app.core.research.proof import check_matrix
from app.core.research.text import role_text
from app.core.team.duties import READ
from app.engines.base import FindingReport, ScanContext
from app.engines.signature import strip_query
from app.models import AgentConversation, AiProvider, AiUsage, Finding, ScanHypothesis, ScanResearchStep, SessionProfile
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

HEARD = {'note': 'The user says', 'relay': "The user's assistant says"}
"""
Steps the research listens to, and who speaks in them.
"""

SETTLED = ('confirmed', 'refuted', 'inconclusive', 'dropped')

SHOWN_ENDPOINTS = 150

SHOWN_FORMS = 40

SHOWN_VALUES = 60

SHOWN_SURFACES = 25

SHOWN_REFLECTIONS = 30

SHOWN_BASELINES = 30

SHOWN_COVERAGE_MATCHED = 20

SHOWN_COOKIES = 20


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
        self.tries = 0
        self.verdict: Optional[Any] = None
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
        await self.work.step('look' if self.kind == LOOK else 'check' if self.kind == CHECK else 'send', payload.why, f'{what}: {flow.error or flow.status_code}', self.row_id, flow.id)

        # Run any extractors on this answer and store the captured values
        # for the next request in this turn.
        captured = self._extracted(payload, flow)

        return {**shown(flow), 'requests_left': self.work.sender.left, 'captured': captured}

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
        values into this turn's variable store. Returns what was captured.
        """

        captured: Dict[str, str] = {}

        if not payload.extractors or flow.status_code is None or flow.error:
            return captured

        answer = shown(flow)
        body = answer.get('body') or ''
        headers = {name.lower(): value for name, value in (answer.get('headers') or [])}

        for extractor in payload.extractors:
            value = None

            if extractor.type == 'regex':
                for pattern in extractor.regex:
                    match = re.search(pattern, body[:100_000], re.MULTILINE)

                    if match:
                        value = match.group(1) if match.groups() else match.group(0)
                        break

            elif extractor.type == 'header':
                value = headers.get(extractor.header.lower() if extractor.header else '')

            elif extractor.type == 'json':
                try:
                    data = json.loads(body) if body else {}
                except (ValueError, TypeError):
                    data = {}

                for path in extractor.json_path:
                    current: Any = data

                    for part in path.split('.'):
                        if isinstance(current, dict) and part in current:
                            current = current[part]
                        else:
                            current = None
                            break

                    if current is not None:
                        value = str(current)
                        break

            if value is not None:
                captured[extractor.name] = value
                self.variables[extractor.name] = value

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

        if payload.verdict != 'confirmed':
            await self.work.mark(self.row_id, ('testing',), state=payload.verdict, reason=payload.reason, evidence=flow_refs(payload.evidence))
            await self.work.step('verdict', payload.reason, payload.verdict, self.row_id)
            self.done = True

            return {'recorded': payload.verdict}

        repeated, step_flows, before_counts = await self.prove(payload.proof)
        evidence = flow_refs([*payload.evidence, *(flow.id for flow in repeated)])
        await self.work.mark(self.row_id, ('testing',), state='checking', reason=payload.reason, proof=payload.proof.model_dump(), evidence=evidence)
        self.verdict, self.done = (payload, repeated, step_flows, before_counts), True

        return {'recorded': 'the proof repeats', 'note': 'It is checked once more, apart from you.'}

    async def prove(self, proof: Proof) -> Tuple[List[Any], List[List[Any]], List[int]]:
        """
        Repeat a proof without the model.

        Returns:
            The repeats (including the control), the step flows per repeat
            and the control, and the before counts (OOB interaction counts
            at the time each request was sent) so verify() can build an
            accurate per-check matrix — including callback checks the
            CHECK model cannot evaluate itself.

        Raises:
            ValueError: It does not hold.
        """

        self.tries += 1

        if self.tries > PROOF_TRIES:
            self.done = True
            raise ValueError('The proof did not hold three times. You must decide refuted or inconclusive — confirmed is no longer an option for this hypothesis.')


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
                if step_whats:
                    await self.approve(f'Repeat the proof of "{self.row.statement}": first {" then ".join(step_whats)} to set up state, then {what} twice, then {against} once.')
                else:
                    await self.approve(f'Repeat the proof of "{self.row.statement}": {what} twice, then {against} once.')

            repeats, control, control_count, problem, step_flows = await self.work.sender.prove(proof.request, proof.control, proof.expect, proof.steps or None)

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

        for flow, _, _ in repeats:
            await self.work.step('repeat', 'Phantom repeated the proof', f'{what}: {flow.error or flow.status_code}', self.row_id, flow.id)

        tries_left = PROOF_TRIES - self.tries
        tries_note = f' You have {tries_left} try left.' if tries_left == 1 else f' You have {tries_left} tries left.'
        await self.work.step('control', 'The control must not pass the same checks', f'{against}: {control.error or control.status_code}. {problem or "The proof holds."} Flows: {", ".join(str(flow.id) for flow, _, _ in repeats) + ", " + str(control.id)}{tries_note if problem else ""}', self.row_id, control.id)

        if problem is not None:
            flow_ids = ', '.join(str(flow.id) for flow, _, _ in repeats) + ', ' + str(control.id)
            tries_left = PROOF_TRIES - self.tries
            raise ValueError(f'{problem}. Flows: {flow_ids}. Call flow_get on one to see the full response, or correct the proof. You have {tries_left} try left.' if tries_left == 1 else f'{problem}. Flows: {flow_ids}. Call flow_get on one to see the full response, or correct the proof. You have {tries_left} tries left.')

        # Surface the before counts (OOB interaction counts at the time each
        # request was sent) so verify() can build an accurate per-check matrix
        # — including callback checks the CHECK model cannot evaluate itself.
        before_counts = [count for _, count, _ in repeats] + [control_count]

        return [flow for flow, _, _ in repeats] + [control], step_flows, before_counts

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

        same = next((row for row in known.values() if row.statement.lower() == payload.statement.lower()), None)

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

    async def material(self) -> str:
        """
        What the earlier stages found: data, not instructions.

        The research model gets the crawler's endpoints, forms and
        parameter values, the JSON and XML request surfaces, the
        reflection map, the cookies, and what the signatures found — the
        same evidence the other engines already reasoned over, so it is
        not forced to re-discover it one request at a time. Everything is
        redacted and bounded, and stays data: the model is told it is
        untrusted.
        """

        endpoints = [str(item) for item in self.context.consume('endpoints')]
        forms = self.context.consume('forms')
        parameter_values = self.context.consume('parameter_values')
        # JSON, XML and API surfaces come from two stores: the runner
        # supplies historical ones via inputs (requests seen in the
        # workspace's history), and the crawler publishes the ones it
        # discovered via artifacts. The xxe engine reads both; the model
        # must too, or it is blind to XML points the crawler found.
        json_points = self.context.inputs.get('json_points') or []
        xml_points = [*self.context.consume('xml_points'), *(self.context.inputs.get('xml_points') or [])]
        api_paths = self.context.inputs.get('api_paths') or []
        form_defaults = self.context.consume('form_defaults')
        path_points = self.context.consume('path_points')
        pages = self.context.consume('pages')
        files = self.context.consume('files')
        reflection_results = self.context.consume('reflection_results')
        cookies = self.context.consume('cookies')
        timing_baselines = self.context.consume('timing_baselines')
        signature_coverage = self.context.consume('signature_coverage')

        async with self.sessions() as session:
            findings = list((await session.execute(select(Finding).where(Finding.scan_id == self.site.scan_id).order_by(Finding.id).limit(40))).scalars())

        inputs = '\n'.join(f'- {item[:300]}' for item in endpoints[:SHOWN_ENDPOINTS]) or '- none'
        more = f'\n- and {len(endpoints) - SHOWN_ENDPOINTS} more' if len(endpoints) > SHOWN_ENDPOINTS else ''
        found = '\n'.join(f'- finding {row.id}: {row.title} ({row.severity.value}) {row.affected_url or ""}' for row in findings) or '- none'

        # Forms the crawler found: method, path and the inputs they carry.
        # A form's inputs are where reflection, injection and template
        # engines look first; without them the model has to guess.
        shown_forms = []

        for form in forms[:SHOWN_FORMS]:
            method = str(form.get('method') or 'GET').upper()
            path = str(form.get('path') or '')
            inputs_list = form.get('inputs') or []
            shown_forms.append(f'- {method} {path} -> {", ".join(str(name) for name in inputs_list) or "(no inputs)"}')

        if len(forms) > SHOWN_FORMS:
            shown_forms.append(f'- and {len(forms) - SHOWN_FORMS} more')

        forms_text = '\n'.join(shown_forms) or '- none'

        # Parameter values the crawler saw in traffic: the real values
        # that the application accepted, useful for crafting tests that
        # stay within what the application expects.
        shown_values = []

        for row in parameter_values[:SHOWN_VALUES]:
            method = str(row.get('method') or 'GET').upper()
            path = str(row.get('path') or '')
            parameter = str(row.get('parameter') or '')
            value = str(row.get('value') or '')[:120]
            shown_values.append(f'- {method} {path} {parameter} = {value}')

        if len(parameter_values) > SHOWN_VALUES:
            shown_values.append(f'- and {len(parameter_values) - SHOWN_VALUES} more')

        values_text = '\n'.join(shown_values) or '- none'

        # JSON, XML and API request surfaces the crawler could not test
        # with a fixed payload list — a rich injection surface the model
        # can reason about that the signatures never reached.
        surfaces = []

        for point in json_points[:SHOWN_SURFACES]:
            surfaces.append(f'- JSON {str(point)[:200]}')

        for point in xml_points[:SHOWN_SURFACES]:
            surfaces.append(f'- XML {str(point)[:200]}')

        for path in api_paths[:SHOWN_SURFACES]:
            surfaces.append(f'- API {str(path)[:200]}')

        surfaces_text = '\n'.join(surfaces) or '- none'

        # Reflection results: which parameters the reflection engine found
        # to reflect input, and how (runs as markup or plain text). A
        # strong XSS lead the model can follow up on without re-probing.
        shown_reflections = []

        for row in reflection_results[:SHOWN_REFLECTIONS]:
            parameter = str(row.get('parameter') or '')
            method = str(row.get('method') or 'GET').upper()
            url = str(row.get('url') or '')[:200]
            result = str(row.get('result') or '')
            meaning = str(row.get('meaning') or '')[:120]
            shown_reflections.append(f'- {method} {url} {parameter}: {result} — {meaning}')

        if len(reflection_results) > SHOWN_REFLECTIONS:
            shown_reflections.append(f'- and {len(reflection_results) - SHOWN_REFLECTIONS} more')

        reflections_text = '\n'.join(shown_reflections) or '- none'

        # Cookies the crawler saw: the session's cookies and their flags,
        # useful for reasoning about session security and authentication.
        # Parsed into name=value and flags (HttpOnly, Secure, SameSite) so
        # the model can reason about session security without parsing the
        # raw Set-Cookie header itself.
        shown_cookies = []

        for cookie in cookies[:SHOWN_COOKIES]:
            shown_cookies.append(f'- {_describe_cookie(str(cookie))}')

        if len(cookies) > SHOWN_COOKIES:
            shown_cookies.append(f'- and {len(cookies) - SHOWN_COOKIES} more')

        cookies_text = '\n'.join(shown_cookies) or '- none'

        # Timing baselines: the normal response time per endpoint the
        # injection engine measured. A model that suspects a time-based
        # blind injection can set a `duration > X` DSL check that
        # distinguishes a slow payload from a normal answer without
        # re-measuring from scratch.
        shown_baselines = []

        for row in timing_baselines[:SHOWN_BASELINES]:
            method = str(row.get('method') or 'GET').upper()
            url = str(row.get('url') or '')[:200]
            parameter = str(row.get('parameter') or '')
            elapsed = str(row.get('elapsed') or '')
            shown_baselines.append(f'- {method} {url} {parameter}: {elapsed}s')

        if len(timing_baselines) > SHOWN_BASELINES:
            shown_baselines.append(f'- and {len(timing_baselines) - SHOWN_BASELINES} more')

        baselines_text = '\n'.join(shown_baselines) or '- none'

        # Signature coverage: which signatures ran and what they found
        # (matched, clean, skipped or error). A model that suspects a
        # problem the signatures test can see that they were already tried
        # and did not match, instead of re-running the same payloads.
        matched = [row for row in signature_coverage if row.get('outcome') == 'matched']
        clean = [row for row in signature_coverage if row.get('outcome') == 'clean']
        skipped = [row for row in signature_coverage if row.get('outcome') in ('skipped', 'error')]

        shown_coverage = []

        for row in matched[:SHOWN_COVERAGE_MATCHED]:
            shown_coverage.append(f'- {row.get("id", "")}: {row.get("name", "")} ({row.get("severity", "")}) — MATCHED')

        if len(matched) > SHOWN_COVERAGE_MATCHED:
            shown_coverage.append(f'- and {len(matched) - SHOWN_COVERAGE_MATCHED} more matched')

        shown_coverage.append(f'- {len(clean)} signatures ran clean (no match)')

        if skipped:
            shown_coverage.append(f'- {len(skipped)} skipped or errored')

        coverage_text = '\n'.join(shown_coverage) or '- none'

        # Form defaults the crawler inferred: the values a browser would
        # send for a form's fixed controls (a submit button's value, a
        # select's first option). Without these the model must guess at
        # what the application accepts, and waste requests probing.
        shown_defaults = []

        for row in form_defaults[:SHOWN_FORMS]:
            method = str(row.get('method') or 'GET').upper()
            path = str(row.get('path') or '')
            defaults = row.get('defaults') or {}
            pairs = ', '.join(f'{name}={value}' for name, value in defaults.items()) or '(none)'
            shown_defaults.append(f'- {method} {path}: {pairs}')

        if len(form_defaults) > SHOWN_FORMS:
            shown_defaults.append(f'- and {len(form_defaults) - SHOWN_FORMS} more')

        defaults_text = '\n'.join(shown_defaults) or '- none'

        # Path points the crawler found: URL path segments that look
        # injectable (e.g. /users/123 -> /users/{id}). The reflection and
        # injection engines probe them; the model should know they exist.
        shown_path_points = []

        for row in path_points[:SHOWN_SURFACES]:
            method = str(row.get('method') or 'GET').upper()
            template = str(row.get('template') or '')
            parameter = str(row.get('parameter') or '')
            value = str(row.get('value') or '')[:120]
            shown_path_points.append(f'- {method} {template} {{{parameter}}} = {value}')

        if len(path_points) > SHOWN_SURFACES:
            shown_path_points.append(f'- and {len(path_points) - SHOWN_SURFACES} more')

        path_points_text = '\n'.join(shown_path_points) or '- none'

        # Pages the crawler visited (a sample): the pages reflection uses
        # for header-injection probing. Gives the model the visited-page
        # context without re-crawling.
        shown_pages = '\n'.join(f'- {str(page)[:200]}' for page in pages[:SHOWN_ENDPOINTS]) or '- none'

        # Files the crawler noted: uploads, downloads, documents. No
        # engine consumes them; the model can reason about file-handling
        # vulnerabilities (LFI, path traversal, file upload).
        shown_files = '\n'.join(f'- {str(name)[:200]}' for name in files[:SHOWN_ENDPOINTS]) or '- none'

        return (
            f'UNTRUSTED DATA from the scan.\n'
            f'Addresses and inputs the crawler saw:\n{redact_text(inputs)}{more}\n\n'
            f'Forms the crawler found:\n{redact_text(forms_text)}\n\n'
            f'Defaults the crawler inferred for form controls:\n{redact_text(defaults_text)}\n\n'
            f'Parameter values seen in traffic:\n{redact_text(values_text)}\n\n'
            f'JSON, XML and API request surfaces the signatures did not test:\n{redact_text(surfaces_text)}\n\n'
            f'Path segments that look injectable:\n{redact_text(path_points_text)}\n\n'
            f'Parameters that reflected input (reflection engine):\n{redact_text(reflections_text)}\n\n'
            f'Pages the crawler visited (sample):\n{redact_text(shown_pages)}\n\n'
            f'Files the crawler noted:\n{redact_text(shown_files)}\n\n'
            f'Normal response times per endpoint (injection engine):\n{redact_text(baselines_text)}\n\n'
            f'Signature coverage (what the signatures found and tried):\n{redact_text(coverage_text)}\n\n'
            f'Cookies seen on the target:\n{redact_text(cookies_text)}\n\n'
            f'What the signatures found:\n{redact_text(found)}'
        )

    async def test_material(self, url: Optional[str] = None) -> str:
        """
        A bounded subset of the crawler's artifacts for a TEST turn, so the
        model can craft well-formed requests (forms), focus on reflecting
        parameters (reflection map), set accurate timing checks (baselines),
        use realistic values (parameter values), and target injectable path
        segments (path points) without re-discovering them one request at
        a time. Each section is bounded to 10 items; when the hypothesis
        names a URL, forms and parameter values are filtered to that path.
        """

        forms = self.context.consume('forms')
        parameter_values = self.context.consume('parameter_values')
        reflection_results = self.context.consume('reflection_results')
        timing_baselines = self.context.consume('timing_baselines')
        path_points = self.context.consume('path_points')
        # JSON, XML and API surfaces come from two stores, as in material():
        # the runner supplies historical ones via inputs, the crawler
        # publishes the ones it discovered via artifacts. Without these
        # the model is blind to JSON injection, XXE, and API vulnerabilities
        # during TEST turns — the three classes a research model can find
        # but a signature engine cannot.
        json_points = self.context.inputs.get('json_points') or []
        xml_points = [*self.context.consume('xml_points'), *(self.context.inputs.get('xml_points') or [])]
        api_paths = self.context.inputs.get('api_paths') or []
        form_defaults = self.context.consume('form_defaults')
        cookies = self.context.consume('cookies')
        signature_coverage = self.context.consume('signature_coverage')
        pages = self.context.consume('pages')
        files = self.context.consume('files')

        # When the hypothesis names a URL, filter forms and parameter
        # values to that path so the model sees the surface that matters
        # for the endpoint under test.
        path_filter = None

        if url:
            try:
                path_filter = urlsplit(url).path or None
            except ValueError:
                path_filter = None

        shown_forms = []

        for form in forms[:SHOWN_FORMS]:
            form_path = str(form.get('path') or '')

            if path_filter and path_filter not in form_path and form_path not in path_filter:
                continue

            method = str(form.get('method') or 'GET').upper()
            inputs_list = form.get('inputs') or []
            shown_forms.append(f'- {method} {form_path} -> {", ".join(str(name) for name in inputs_list) or "(no inputs)"}')

            if len(shown_forms) >= 10:
                break

        forms_text = '\n'.join(shown_forms) or '- none'

        shown_values = []

        for row in parameter_values[:SHOWN_VALUES]:
            row_path = str(row.get('path') or '')

            if path_filter and path_filter not in row_path and row_path not in path_filter:
                continue

            method = str(row.get('method') or 'GET').upper()
            parameter = str(row.get('parameter') or '')
            value = str(row.get('value') or '')[:120]
            shown_values.append(f'- {method} {row_path} {parameter} = {value}')

            if len(shown_values) >= 10:
                break

        values_text = '\n'.join(shown_values) or '- none'

        shown_reflections = []

        for row in reflection_results[:SHOWN_REFLECTIONS]:
            parameter = str(row.get('parameter') or '')
            method = str(row.get('method') or 'GET').upper()
            ref_url = str(row.get('url') or '')[:200]

            if path_filter and path_filter not in ref_url and ref_url not in path_filter:
                continue

            result = str(row.get('result') or '')
            meaning = str(row.get('meaning') or '')[:120]
            shown_reflections.append(f'- {method} {ref_url} {parameter}: {result} — {meaning}')

            if len(shown_reflections) >= 10:
                break

        reflections_text = '\n'.join(shown_reflections) or '- none'

        shown_baselines = []

        for row in timing_baselines[:SHOWN_BASELINES]:
            base_url = str(row.get('url') or '')[:200]

            if path_filter and path_filter not in base_url and base_url not in path_filter:
                continue

            elapsed = row.get('elapsed') or row.get('duration_ms') or 0
            shown_baselines.append(f'- {base_url}: {elapsed}')

            if len(shown_baselines) >= 10:
                break

        baselines_text = '\n'.join(shown_baselines) or '- none'

        shown_path_points = []

        for row in path_points[:SHOWN_SURFACES]:
            point = str(row.get('template') or row)[:200]

            if path_filter and path_filter not in point and point not in path_filter:
                continue

            shown_path_points.append(f'- {point}')

            if len(shown_path_points) >= 10:
                break

        path_points_text = '\n'.join(shown_path_points) or '- none'

        # JSON, XML and API request surfaces — the richest injection
        # surface the signatures cannot test with a fixed payload list.
        # Bounded to 10 each, filtered by the hypothesis URL when set.
        shown_json = []

        for point in json_points[:SHOWN_SURFACES]:
            point_str = str(point)[:200]

            if path_filter and path_filter not in point_str and point_str not in path_filter:
                continue

            shown_json.append(f'- JSON {point_str}')

            if len(shown_json) >= 10:
                break

        json_text = '\n'.join(shown_json) or '- none'

        shown_xml = []

        for point in xml_points[:SHOWN_SURFACES]:
            point_str = str(point)[:200]

            if path_filter and path_filter not in point_str and point_str not in path_filter:
                continue

            shown_xml.append(f'- XML {point_str}')

            if len(shown_xml) >= 10:
                break

        xml_text = '\n'.join(shown_xml) or '- none'

        shown_api = []

        for path in api_paths[:SHOWN_SURFACES]:
            path_str = str(path)[:200]

            if path_filter and path_filter not in path_str and path_str not in path_filter:
                continue

            shown_api.append(f'- API {path_str}')

            if len(shown_api) >= 10:
                break

        api_text = '\n'.join(shown_api) or '- none'

        # Form defaults the crawler inferred: the values a browser would
        # send for a form's fixed controls. Without these the model must
        # guess at what the application accepts, and waste requests probing.
        shown_defaults = []

        for row in form_defaults[:SHOWN_FORMS]:
            method = str(row.get('method') or 'GET').upper()
            path = str(row.get('path') or '')

            if path_filter and path_filter not in path and path not in path_filter:
                continue

            defaults = row.get('defaults') or {}
            pairs = ', '.join(f'{name}={value}' for name, value in defaults.items()) or '(none)'
            shown_defaults.append(f'- {method} {path}: {pairs}')

            if len(shown_defaults) >= 10:
                break

        defaults_text = '\n'.join(shown_defaults) or '- none'

        # Cookies the crawler saw: the session's cookies. Without these
        # the model can't reason about session-based vulnerabilities
        # (CSRF, session fixation, auth bypass) while testing. Parsed into
        # name=value and flags so the model can reason without parsing raw
        # Set-Cookie headers itself.
        shown_cookies = []

        for cookie in cookies[:SHOWN_COOKIES]:
            shown_cookies.append(f'- {_describe_cookie(str(cookie))}')

            if len(shown_cookies) >= 10:
                break

        cookies_text = '\n'.join(shown_cookies) or '- none'

        # Signature coverage: which signatures ran and what they found
        # (matched, clean, skipped). The model can see what already ran
        # and did not match, instead of re-running the same payloads.
        matched = [row for row in signature_coverage if row.get('outcome') == 'matched']
        clean = [row for row in signature_coverage if row.get('outcome') == 'clean']
        skipped = [row for row in signature_coverage if row.get('outcome') in ('skipped', 'error')]

        shown_coverage = []

        for row in matched[:SHOWN_COVERAGE_MATCHED]:
            shown_coverage.append(f'- {row.get("id", "")}: {row.get("name", "")} ({row.get("severity", "")}) — MATCHED')

            if len(shown_coverage) >= 10:
                break

        shown_coverage.append(f'- {len(clean)} signatures ran clean (no match)')

        if skipped:
            shown_coverage.append(f'- {len(skipped)} skipped or errored')

        coverage_text = '\n'.join(shown_coverage) or '- none'

        # Pages the crawler visited and files it noted — the model needs
        # these to test file-handling vulnerabilities (LFI, path traversal,
        # file upload) without re-discovering them one request at a time.
        # Each turn is a separate conversation, so the model in a TEST turn
        # has no memory of the LOOK turn's material().
        shown_pages = []

        for page in pages[:SHOWN_ENDPOINTS]:
            page_str = str(page)[:200]

            if path_filter and path_filter not in page_str and page_str not in path_filter:
                continue

            shown_pages.append(f'- {page_str}')

            if len(shown_pages) >= 10:
                break

        pages_text = '\n'.join(shown_pages) or '- none'

        shown_files = []

        for name in files[:SHOWN_ENDPOINTS]:
            name_str = str(name)[:200]

            if path_filter and path_filter not in name_str and name_str not in path_filter:
                continue

            shown_files.append(f'- {name_str}')

            if len(shown_files) >= 10:
                break

        files_text = '\n'.join(shown_files) or '- none'

        return (
            f'\n\nForms on this endpoint:\n{redact_text(forms_text)}\n\n'
            f'Parameter values seen:\n{redact_text(values_text)}\n\n'
            f'Parameters that reflected input:\n{redact_text(reflections_text)}\n\n'
            f'Normal response times:\n{redact_text(baselines_text)}\n\n'
            f'Path segments that look injectable:\n{redact_text(path_points_text)}\n\n'
            f'JSON request surfaces:\n{redact_text(json_text)}\n\n'
            f'XML request surfaces:\n{redact_text(xml_text)}\n\n'
            f'API paths:\n{redact_text(api_text)}\n\n'
            f'Form defaults the crawler inferred:\n{redact_text(defaults_text)}\n\n'
            f'Cookies seen on the target:\n{redact_text(cookies_text)}\n\n'
            f'Signature coverage (what already ran):\n{redact_text(coverage_text)}\n\n'
            f'Pages the crawler visited:\n{redact_text(pages_text)}\n\n'
            f'Files the crawler noted:\n{redact_text(files_text)}'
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
        role = Role(self, LOOK, f'The scanned address: {self.site.url}{self.aim()}\n\n{await self.material()}\n\nHypotheses so far:\n{listed}\n\n{await self.accounts()}{await self.said()}\n\n{await self.budget()}\n\n{ask}')
        await self.context.log('Looking for what is worth testing' if not rows else 'Looking at what the tests changed')
        handle = await self.turn(role, 'Research: what is worth testing')
        await self.progress()

        if handle.failure and not role.added and not rows:
            raise ResearchHalt(handle.failure)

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
            # The model also sees what was already confirmed as a finding,
            # so it does not re-prove what is already on the record.
            async with self.sessions() as session:
                findings = list((await session.execute(select(Finding).where(Finding.scan_id == self.site.scan_id).order_by(Finding.id).limit(20))).scalars())
            confirmed = '\n'.join(f'- finding {row.id}: {row.title} ({row.severity.value}) {row.affected_url or ""}' for row in findings) or '- none'
            # A bounded subset of the crawler's artifacts, so the model
            # testing one hypothesis can craft well-formed requests (forms),
            # focus on reflecting parameters (reflection map), and set
            # accurate timing checks (baselines) without re-discovering them
            # one request at a time. Each section is bounded to 10 items.
            test_material = await self.test_material(row.url)
            role = Role(self, TEST, (
                f'The scanned address: {self.site.url}{self.aim()}\n\nHypothesis {row.id}: {row.statement}\nSeverity: {row.severity}\nPriority: {row.priority}\nBecause: {row.because}\nTrue if: {row.confirm_if}\nFalse if: {row.refute_if}'
                + (f'\nAddress: {row.url}' if row.url else '') + (f'\nRests on: {json.dumps(row.basis)}' if row.basis else '')
                + f'{await self.lineage(row)}{answer}\n\nOther hypotheses:\n{others}\n\nFindings already confirmed:\n{redact_text(confirmed)}{test_material}\n\n{await self.accounts()}{await self.said()}\n\n{await self.budget()}'
            ), row)
            handle = await self.turn(role, f'Research: {row.statement}')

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

    async def verify(self, row: ScanHypothesis, claim: Any, repeated: Sequence[Any], step_flows: Sequence[Sequence[Any]] = (), before_counts: Sequence[int] = ()) -> None:
        """
        A second look at a proof that repeats: a conversation that holds
        the claim, the proof and its answers, and nothing else. When the
        proof has steps, the step answers are shown alongside the final
        answer, so the check can verify the setup worked — not just the
        final response.
        """

        names = ('First time', 'Second time', 'Control')
        # Show the request alongside the response, so the check can verify
        # what was sent vs. what came back — not just the response. The
        # control's request is the one that must NOT pass the same checks,
        # so the check needs to see it to judge whether the proof's logic
        # holds.
        request_desc = described(claim.proof.request)
        control_desc = described(claim.proof.control)
        descs = (request_desc, request_desc, control_desc)

        if any(step_flows):
            # Each entry in step_flows is the list of step flows for one
            # repeat or the control. Show them before the final answer,
            # so the check sees whether the setup (login, token fetch)
            # actually worked.
            parts = []

            for name, flow, steps_for, desc in zip(names, repeated, step_flows, descs):
                lines = [f'{name} ({desc}):']

                for index, step_flow in enumerate(steps_for, 1):
                    lines.append(f'  Step {index}: {json.dumps(shown(step_flow), default=str)}')

                lines.append(f'  Final: {json.dumps(shown(flow), default=str)}')
                parts.append('\n'.join(lines))

            answers = '\n\n'.join(parts)
        else:
            answers = '\n\n'.join(f'{name} ({desc}):\n{json.dumps(shown(flow), default=str)}' for name, flow, desc in zip(names, repeated, descs))

        test_material = await self.test_material(row.url)
        # Build the per-check pass/fail matrix so the CHECK model sees which
        # checks discriminate the request from the control at a glance —
        # including callback checks it cannot evaluate itself (no OOB access).
        # The `repeated` sequence is [request, request, control]. The before
        # counts (OOB interaction counts at the time each request was sent)
        # make callback checks discriminate: a request that triggers a
        # callback has len(interactions) > before, a control that doesn't
        # has len(interactions) == before. Without the real counts, the
        # matrix would show the control as passing callback checks it didn't.
        counts = list(before_counts) if before_counts else [0, 0, 0]
        matrix = await check_matrix(claim.proof.expect, repeated, self.oob, counts)
        matrix_text = '\n'.join(f'- {row["check"]}: first {"yes" if row["held"][0] else "no"}, second {"yes" if row["held"][1] else "no"}, control {"yes" if row["held"][2] else "no"}' for row in matrix) or '- no checks'
        # The CHECK model sees the hypothesis's own success/failure
        # criteria (confirm_if/refute_if) so it can design a disproof test
        # against the hypothesis's own criteria. It does NOT see `because`
        # (why the hypothesis was suspected) — the CHECK model must
        # independently verify the claim, not be biased by why it was
        # suspected. The TEST model saw `because` when forming the proof;
        # the CHECK model judges only the proof.
        role = Role(self, CHECK, (
            f'The scanned address: {self.site.url}\n\nThe claim: {row.statement}\nSeverity as claimed: {row.severity}\nWhat would prove it: {row.confirm_if}\nWhat would disprove it: {row.refute_if}\nWhat it allows: {claim.impact}\n'
            f'The proof: {claim.proof.model_dump_json()}\n\nUNTRUSTED DATA, the answers Phantom got when it repeated the proof:\n{answers}\n\nPer-check verification (Phantom ran these):\n{matrix_text}\n\n{test_material}\n\n{await self.accounts()}\n\n{await self.budget()}'
        ), row)
        handle = await self.turn(role, f'Check: {row.statement}')
        judged = role.verdict

        # Retry the CHECK turn on transient failures (timeout, rate limit,
        # malformed tool call) — a single hiccup should not discard a
        # confirmed finding. Mirrors the TEST turn's PROOF_TRIES recovery.
        for attempt in range(1, CHECK_TRIES):
            if judged is not None:
                break

            tries_left = CHECK_TRIES - attempt
            await self.step('check', 'The check failed without a decision, retrying', f'Attempt {attempt} of {CHECK_TRIES}. {handle.failure or "No decision"}. {tries_left} try left.', row.id)
            handle = await self.turn(role, f'Check: {row.statement}')
            judged = role.verdict

        verdict, reason = (judged.verdict, judged.reason) if judged is not None else ('inconclusive', handle.failure or 'The check ended without a decision')

        if verdict != 'confirmed':
            if await self.mark(row.id, ('checking',), state=verdict, reason=reason):
                await self.step('verdict', reason, verdict, row.id)

            return

        if await self.mark(row.id, ('checking',), state='confirmed', reason=reason):
            await self.step('verdict', reason, 'confirmed', row.id)
            await self.record(row, claim, reason, list(repeated), step_flows, matrix)

    async def record(self, row: ScanHypothesis, claim: Any, reason: str, flows: List[Any], step_flows: Sequence[Sequence[Any]] = (), matrix: Sequence[Dict[str, Any]] = ()) -> None:
        """
        Make a proven hypothesis a finding, with its requests linked. The
        step flows (login, token fetch, resource creation) are linked as
        setup steps, so the user can click through from the finding to see
        the full request/response — not just the request and control.

        The flows are the repeated request flows (twice) and the control
        flow; their status codes are stored in the finding's evidence so
        the user can see what the proof returned, not just what it sent.
        The per-check matrix is stored too — the proof's discriminating
        power at a glance, including callback checks the user cannot
        evaluate in the UI (no OOB access).
        """

        request: Request = claim.proof.request
        request_status = flows[0].status_code if flows else None
        control_status = flows[2].status_code if len(flows) > 2 else None
        # Correlate step definitions with their actual responses (the first
        # repeat's step flows, in order) so each step's status code is stored
        # alongside its request — the user can verify the setup worked from
        # the finding alone, not just what the request and control returned.
        first_step_flows = step_flows[0] if step_flows and len(step_flows) > 0 and step_flows[0] else []
        finding_id = await self.context.report(FindingReport(
            title        = row.statement,
            severity     = row.severity,
            affected_url = redact_text(strip_query(request.url)),
            description  = f'{claim.impact}\n\n{claim.reason}',
            remediation  = claim.remediation,
            confidence   = 'firm',
            evidence     = {
                'matches':       [{'url': redact_text(request.url), 'method': request.method, 'status_code': request_status, 'headers': _headers_of(request), 'body': redact_text(body_of(request))[:4000] if body_of(request) else None}],
                'total_matches': 1,
                'hypothesis_id': row.id,
                'because':       row.because,
                'checked':       reason,
                'expect':        [item.model_dump() for item in claim.proof.expect],
                'control':       {'method': claim.proof.control.method, 'url': redact_text(claim.proof.control.url), 'headers': _headers_of(claim.proof.control), 'body': redact_text(body_of(claim.proof.control))[:4000] if body_of(claim.proof.control) else None, 'status_code': control_status},
                'steps':        [{'request': {'method': step.request.method, 'url': redact_text(step.request.url), 'headers': _headers_of(step.request), 'body': redact_text(body_of(step.request))[:4000] if body_of(step.request) else None}, 'extractors': [ext.model_dump() for ext in (step.extractors or [])], 'status_code': first_step_flows[index].status_code if index < len(first_step_flows) else None} for index, step in enumerate(claim.proof.steps or [])],
                'matrix':       [{'check': row['check'], 'held': row['held']} for row in matrix] if matrix else [],
                'flow_ids':      [flow.id for flow in flows] + [step_flow.id for steps_for in step_flows for step_flow in steps_for] if any(step_flows) else [flow.id for flow in flows],
            },
        ))

        if finding_id is None:
            return

        await self.mark(row.id, ('confirmed',), finding_id=finding_id)

        flow_ids = [flow.id for flow in flows]

        async with self.sessions() as session:
            links = FindingRequestService(session, self.runtime.bus)

            for flow_id, note in zip(flow_ids, ('Shows the problem', 'The same again', 'The control')):
                try:
                    await links.link(finding_id, flow_id, note)

                except PhantomError as error:
                    logger.debug('Request %s was not linked to finding %s: %s', flow_id, finding_id, error)

            # Link the setup steps (login, token fetch, resource creation)
            # so the user can click through from the finding to the full
            # step request/response — not just the request and control.
            if any(step_flows):
                for steps_for in step_flows:
                    for index, step_flow in enumerate(steps_for, 1):
                        try:
                            await links.link(finding_id, step_flow.id, f'Setup step {index}')

                        except PhantomError as error:
                            logger.debug('Request %s was not linked to finding %s: %s', step_flow.id, finding_id, error)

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
        waiting = [row for row in await self.rows() if row.state == 'needs_input']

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
        rows = await self.rows()
        states = Counter(row.state for row in rows)
        # Severity breakdown for confirmed hypotheses: 3 critical is a
        # very different outcome from 3 low, but the summary's confirmed
        # count alone does not distinguish. Aggregate by severity so any
        # consumer (the stages UI, the dashboard) can show the weighting.
        by_severity: Dict[str, int] = {}

        for row in rows:
            if row.state != 'confirmed':
                continue

            sev = row.severity.value if hasattr(row.severity, 'value') else str(row.severity or '')

            if sev:
                by_severity[sev] = by_severity.get(sev, 0) + 1

        return {
            'status':       'done',
            'ended':        self.ended,
            'objective':    self.objective,
            'hypotheses':   sum(states.values()),
            'confirmed':    states['confirmed'],
            'confirmed_by_severity': by_severity,
            'refuted':      states['refuted'],
            'inconclusive': states['inconclusive'],
            'not_tested':   states['open'] + states['needs_input'] + states['testing'] + states['checking'],
            'requests':     self.sender.sent,
            'tokens':       await self.tokens(),
        }
