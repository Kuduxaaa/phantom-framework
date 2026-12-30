"""
Reading a scan's research, and steering it while the scan runs. An agent
may read it and steer it through its own calls; answering a question and
approving a request stay the user's.
"""

import re

from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.redaction.text import redact_text
from app.models import Agent, AgentApproval, AgentConversation, AiUsage, Finding, ProxyFlow, ScanHypothesis, ScanResearchStep
from app.runtime.flows import body_content, present_body
from app.schemas.proxy import BodyPart
from app.schemas.scan import ScanConfig
from app.schemas.scan_research import CheckResultRead, ExpectCheckRead, ExtractorRead, HypothesisRead, ProofRead, ProofRequestRead, ProofStepRead, ResearchStepRead, ScanResearch
from app.services.agents.access import refuse_agents
from app.services.bridge.views import approval_read
from app.services.scan_service import ScanService


STEPS_SHOWN = 500

EXCERPT = 2_000
"""
Characters of a request or response body shown with its step.
"""

PARTIAL_WORD = re.compile(r'[^\s",;&<>]+$')

UNFINISHED = 'The scan ended before this was settled.'

STEPS_TOLD = 30


def body_excerpt(flow: ProxyFlow, part: BodyPart) -> Optional[str]:
    """
    The start of a text body, credentials masked; None for an empty or a
    binary one. The word the cut falls in is left out: half a token would
    not be recognised as one.
    """

    body = body_content(flow, part, decoded=True)

    if body is None:
        return None

    start = body.data[:EXCERPT * 4]
    shown = present_body(start, len(start), True, [('content-type', body.media_type)])

    if shown is None or shown.encoding != 'utf-8':
        return None

    text = shown.content

    if len(text) > EXCERPT or len(start) < len(body.data):
        text = PARTIAL_WORD.sub('', text[:EXCERPT])

    return redact_text(text) or None


class ScanResearchService(ScanService):
    """
    The research of the scans of a workspace.
    """

    async def read(self, scan_id: int) -> ScanResearch:
        """
        Everything the research thought and did.
        """

        refuse_agents('scans.research')
        scan = await self.get(scan_id)
        runtime = self.runner.research
        live = runtime is not None and runtime.work(scan_id) is not None
        options = ScanConfig.model_validate({'research': (scan.config or {}).get('research') or {}}).research

        rows = await self._rows(select(ScanHypothesis).where(ScanHypothesis.scan_id == scan_id).order_by(ScanHypothesis.id))
        steps = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id).order_by(ScanResearchStep.id.desc()).limit(STEPS_SHOWN))
        requests = (await self.session.execute(select(func.count()).select_from(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id, ScanResearchStep.flow_id.is_not(None)))).scalar_one()
        talks = select(AgentConversation.id).where(AgentConversation.scan_id == scan_id)
        tokens = (await self.session.execute(select(func.coalesce(func.sum(AiUsage.input_tokens + AiUsage.output_tokens), 0)).where(AiUsage.conversation_id.in_(talks)))).scalar_one()
        approvals = await self._rows(select(AgentApproval).where(AgentApproval.conversation_id.in_(talks), AgentApproval.state == 'pending').order_by(AgentApproval.id)) if live else []
        public = dict((await self.session.execute(select(Agent.id, Agent.public_id).where(Agent.id.in_([row.requested_by_agent_id for row in approvals])))).all())

        # Load the findings the confirmed hypotheses point at, so their
        # evidence (the proof: request, expect checks, control) can be
        # attached to the hypothesis the user reads.
        finding_ids = [row.finding_id for row in rows if row.finding_id is not None]
        findings = {row.id: row for row in (await self._rows(select(Finding).where(Finding.id.in_(finding_ids))))} if finding_ids else {}

        # Load the flows the steps reference, so the user can see the
        # request and response bodies that back each step — not just a
        # one-line outcome.
        flow_ids = [step.flow_id for step in steps if step.flow_id is not None]
        flows = {row.id: row for row in (await self._rows(select(ProxyFlow).where(ProxyFlow.id.in_(flow_ids))))} if flow_ids else {}

        return ScanResearch(
            scan_id      = scan_id,
            live         = live,
            objective    = (options.objective or '').strip(),
            requests     = requests,
            max_requests = options.max_requests,
            tokens       = int(tokens),
            max_tokens   = options.max_tokens,
            hypotheses   = [self._shown(row, live, findings.get(row.finding_id) if row.finding_id is not None else None) for row in rows],
            steps        = [self._step_read(step, flows.get(step.flow_id) if step.flow_id is not None else None) for step in reversed(steps)],
            approvals    = [approval_read(row, public) for row in approvals],
        )

    async def overview(self, scan_id: int) -> Dict[str, Any]:
        """
        The research as an agent reads it: the hypotheses, what was said
        and the newest steps, with credentials masked.
        """

        scan = await self.get(scan_id)
        live = self.runner.research is not None and self.runner.research.work(scan_id) is not None
        options = ScanConfig.model_validate({'research': (scan.config or {}).get('research') or {}}).research
        rows = await self._rows(select(ScanHypothesis).where(ScanHypothesis.scan_id == scan_id).order_by(ScanHypothesis.id))
        steps = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id).order_by(ScanResearchStep.id.desc()).limit(STEPS_TOLD))
        said = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id, ScanResearchStep.kind.in_(('note', 'relay'))).order_by(ScanResearchStep.id))

        return {
            'scan_id':    scan_id,
            'status':     scan.status.value.lower(),
            'live':       live,
            'objective':  (options.objective or '').strip(),
            'hypotheses': [self._told(self._shown(row, live)) for row in rows],
            'said':       [{'by': 'user' if step.kind == 'note' else 'agent', 'text': redact_text(step.why)} for step in said],
            'steps':      [{'hypothesis_id': step.hypothesis_id, 'kind': step.kind, 'why': redact_text(step.why), 'flow_id': step.flow_id} for step in reversed(steps)],
        }

    @staticmethod
    def _told(item: HypothesisRead) -> Dict[str, Any]:
        record = item.model_dump(mode='json', include={'id', 'statement', 'because', 'severity', 'url', 'state', 'reason', 'question', 'finding_id', 'evidence'}, exclude_none=True)

        return {key: redact_text(value) if isinstance(value, str) else value for key, value in record.items()}

    async def steer(self, scan_id: int, text: Optional[str] = None, hypothesis_id: Optional[int] = None, action: Optional[str] = None) -> Dict[str, Any]:
        """
        An agent's say in the running research: a message, a hypothesis to
        test next or leave out, or both. The scan's own limits hold.

        Raises:
            InvalidValueError: There is nothing to do, or half of it.
            InvalidStateError: The research is not running, or the
                hypothesis is settled.
        """

        if (hypothesis_id is None) != (action is None) or (text is None and action is None):
            raise InvalidValueError('Give a message, or a hypothesis_id together with an action, or both')

        work = await self._work(scan_id)
        research = self.runner.research

        if hypothesis_id is not None:
            row = await self._hypothesis(scan_id, hypothesis_id)

            if not await (research.pick if action == 'next' else research.drop)(work, row, by_agent=True):
                raise InvalidStateError('This hypothesis is being tested or already settled')

        if text is not None:
            await research.say(work, text, by_agent=True)

        self.session.expire_all()

        return await self.overview(scan_id)

    @staticmethod
    def _step_read(step: ScanResearchStep, flow: Optional[ProxyFlow] = None) -> ResearchStepRead:
        """
        A step with the request and response body excerpts when it sent one.
        """

        read = ResearchStepRead.model_validate(step)

        if flow is None:
            return read

        return read.model_copy(update={
            'request_method':       flow.method,
            'request_url':          redact_text(flow.path + (('?' + flow.query) if flow.query else '')),
            'request_excerpt':      body_excerpt(flow, 'request'),
            'response_status':      flow.status_code,
            'response_duration_ms': flow.duration_ms,
            'response_excerpt':     body_excerpt(flow, 'response'),
        })

    @staticmethod
    def _shown(row: ScanHypothesis, live: bool, finding: Optional[Finding] = None) -> HypothesisRead:
        """
        A hypothesis; one a finished scan left half tested is unsettled.
        """

        read = HypothesisRead.model_validate(row)

        if live or row.state not in ('testing', 'checking'):
            settled = read
        else:
            settled = read.model_copy(update={'state': 'inconclusive', 'reason': UNFINISHED})

        # Attach the proof from the finding's evidence, so the user can
        # see the request, the expect checks, and the control that back
        # the confirmed finding — not just a one-line verdict.
        proof = ScanResearchService._proof_of(finding)

        if proof is not None:
            return settled.model_copy(update={'proof': proof})

        return settled

    @staticmethod
    def _proof_of(finding: Optional[Finding]) -> Optional[ProofRead]:
        """
        Build a ProofRead from the finding's evidence JSON, redacted.

        The research engine stores the proof in evidence under `expect`,
        `control` and `matches` when it records a confirmed hypothesis.
        """

        if finding is None or not isinstance(finding.evidence, dict):
            return None

        evidence = finding.evidence
        matches = evidence.get('matches') or []

        if not matches:
            return None

        first = matches[0] if isinstance(matches, list) else {}
        request = ProofRequestRead(
            method      = str(first.get('method') or 'GET'),
            url         = redact_text(str(first.get('url') or '')),
            headers     = redact_text(str(first.get('headers') or ''))[:4000] if first.get('headers') else None,
            body        = redact_text(str(first.get('body') or ''))[:4000] if first.get('body') else None,
            status_code = first.get('status_code'),
            account      = first.get('account'),
            account_name = first.get('account_name'),
        )

        expect_raw = evidence.get('expect') or []
        expect = []

        for item in expect_raw:
            if not isinstance(item, dict):
                continue

            expect.append(ExpectCheckRead(
                type     = str(item.get('type') or 'word'),
                part     = item.get('part'),
                words    = [redact_text(str(word)) for word in (item.get('words') or [])],
                status   = list(item.get('status') or []),
                regex    = [redact_text(str(pattern)) for pattern in (item.get('regex') or [])],
                size     = list(item.get('size') or []),
                dsl      = [redact_text(str(expression)) for expression in (item.get('dsl') or [])],
                callback = redact_text(str(item.get('callback') or '')) or None,
                negative = bool(item.get('negative')),
            ))

        control_data = evidence.get('control') or {}

        if isinstance(control_data, dict):
            # Newer findings store the control as a dict with method, url, body.
            control = ProofRequestRead(
                method      = str(control_data.get('method') or 'GET'),
                url         = redact_text(str(control_data.get('url') or '')),
                headers     = redact_text(str(control_data.get('headers') or ''))[:4000] if control_data.get('headers') else None,
                body        = redact_text(str(control_data.get('body') or ''))[:4000] if control_data.get('body') else None,
                status_code = control_data.get('status_code'),
                account      = control_data.get('account'),
                account_name = control_data.get('account_name'),
            )
        else:
            # Older findings stored the control as a described string. Fall
            # back to the legacy display so a confirmed finding from before
            # the fix still shows something.
            control = ProofRequestRead(
                method = 'GET',
                url    = redact_text(str(control_data or '')),
                body   = None,
            )

        steps_raw = evidence.get('steps') or []
        steps = []

        for item in steps_raw:
            if not isinstance(item, dict):
                continue

            req = item.get('request') or {}
            exts_raw = item.get('extractors') or []
            extractors = []

            for ext in exts_raw:
                if not isinstance(ext, dict):
                    continue

                extractors.append(ExtractorRead(
                    name=str(ext.get('name') or ''),
                    type=str(ext.get('type') or 'regex'),
                    regex=[redact_text(str(p)) for p in (ext.get('regex') or [])],
                    header=redact_text(str(ext.get('header'))) if ext.get('header') else None,
                    json_path=[redact_text(str(p)) for p in (ext.get('json_path') or [])],
                ))

            steps.append(ProofStepRead(
                request=ProofRequestRead(
                    method=str(req.get('method') or 'GET'),
                    url=redact_text(str(req.get('url') or '')),
                    headers=redact_text(str(req.get('headers') or ''))[:4000] if req.get('headers') else None,
                    body=redact_text(str(req.get('body') or ''))[:4000] if req.get('body') else None,
                    status_code=item.get('status_code'),
                    account=req.get('account'),
                    account_name=req.get('account_name'),
                ),
                extractors=extractors,
            ))

        # The per-check matrix: which checks each flow passed, so the
        # user can verify the proof's discriminating power at a glance —
        # including callback checks the user cannot evaluate in the UI.
        matrix_raw = evidence.get('matrix') or []
        matrix = []

        for row in matrix_raw:
            if not isinstance(row, dict):
                continue

            held = row.get('held') or []

            matrix.append(CheckResultRead(
                check=str(row.get('check') or ''),
                held=[bool(value) for value in held] if isinstance(held, list) else [],
            ))

        caveats = [redact_text(str(text)) for text in evidence.get('caveats') or []]

        return ProofRead(request=request, expect=expect, control=control, steps=steps, matrix=matrix, caveats=caveats)

    async def _rows(self, query: Any) -> List[Any]:
        return list((await self.session.execute(query)).scalars())

    async def _going(self, scan_id: int) -> Any:
        """
        The running research of a scan.

        Raises:
            InvalidStateError: It is not going on.
        """

        refuse_agents('scans.research')
        
        return await self._work(scan_id)

    async def _work(self, scan_id: int) -> Any:
        await self.get(scan_id)
        work = self.runner.research.work(scan_id) if self.runner.research is not None else None

        if work is None:
            raise InvalidStateError('The research of this scan is not running')

        return work

    async def _hypothesis(self, scan_id: int, hypothesis_id: int) -> ScanHypothesis:
        row = await self.session.get(ScanHypothesis, hypothesis_id)

        if row is None or row.scan_id != scan_id:
            raise NotFoundError('Hypothesis', hypothesis_id)

        return row

    async def say(self, scan_id: int, text: str) -> ScanResearch:
        await self.runner.research.say(await self._going(scan_id), text)

        return await self.read(scan_id)

    async def change(self, scan_id: int, hypothesis_id: int, action: str) -> ScanResearch:
        """
        Test a hypothesis next, or leave it out.

        Raises:
            InvalidStateError: It is settled already.
        """

        work = await self._going(scan_id)
        row = await self._hypothesis(scan_id, hypothesis_id)
        research = self.runner.research

        if not await (research.pick(work, row) if action == 'next' else research.drop(work, row)):
            raise InvalidStateError('This hypothesis is being tested or already settled')

        self.session.expire_all()

        return await self.read(scan_id)

    async def answer(self, scan_id: int, hypothesis_id: int, text: str) -> ScanResearch:
        """
        Answer what a test asked.

        Raises:
            InvalidStateError: Nothing is asked.
        """

        work = await self._going(scan_id)

        if not await self.runner.research.answer(work, await self._hypothesis(scan_id, hypothesis_id), text):
            raise InvalidStateError('This hypothesis does not wait for an answer')

        self.session.expire_all()

        return await self.read(scan_id)
