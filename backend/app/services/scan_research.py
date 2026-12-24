"""
Reading a scan's research, and steering it while the scan runs. An agent
may read it and steer it through its own calls; answering a question and
approving a request stay the user's.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.redaction.text import redact_text
from app.models import Agent, AgentApproval, AgentConversation, AiUsage, ScanHypothesis, ScanResearchStep
from app.schemas.scan import ScanConfig
from app.schemas.scan_research import HypothesisRead, ResearchStepRead, ScanResearch
from app.services.agents.access import refuse_agents
from app.services.bridge.views import approval_read
from app.services.scan_service import ScanService


STEPS_SHOWN = 500

UNFINISHED = 'The scan ended before this was settled.'

STEPS_TOLD = 30


class ScanResearchService(ScanService):
    """
    The research of the scans of a vault.
    """

    async def read(self, vault_id: int, scan_id: int) -> ScanResearch:
        """
        Everything the research thought and did.
        """

        refuse_agents('scans.research')
        scan = await self.get(vault_id, scan_id)
        runtime = self.runner.research
        live = runtime is not None and runtime.work(scan_id) is not None
        options = ScanConfig.model_validate({'research': (scan.config or {}).get('research') or {}}).research

        rows = await self._rows(select(ScanHypothesis).where(ScanHypothesis.scan_id == scan_id).order_by(ScanHypothesis.id))
        steps = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id).order_by(ScanResearchStep.id.desc()).limit(STEPS_SHOWN))
        requests = (await self.session.execute(select(func.count()).select_from(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id, ScanResearchStep.kind.in_(('look', 'send', 'check', 'repeat', 'control'))))).scalar_one()
        talks = select(AgentConversation.id).where(AgentConversation.scan_id == scan_id)
        tokens = (await self.session.execute(select(func.coalesce(func.sum(AiUsage.input_tokens + AiUsage.output_tokens), 0)).where(AiUsage.conversation_id.in_(talks)))).scalar_one()
        approvals = await self._rows(select(AgentApproval).where(AgentApproval.conversation_id.in_(talks), AgentApproval.state == 'pending').order_by(AgentApproval.id)) if live else []
        public = dict((await self.session.execute(select(Agent.id, Agent.public_id).where(Agent.id.in_([row.requested_by_agent_id for row in approvals])))).all())

        return ScanResearch(
            scan_id      = scan_id,
            live         = live,
            requests     = requests,
            max_requests = options.max_requests,
            tokens       = int(tokens),
            max_tokens   = options.max_tokens,
            hypotheses   = [self._shown(row, live) for row in rows],
            steps        = [ResearchStepRead.model_validate(step) for step in reversed(steps)],
            approvals    = [approval_read(row, public) for row in approvals],
        )

    async def overview(self, vault_id: int, scan_id: int) -> Dict[str, Any]:
        """
        The research as an agent reads it: the hypotheses, what was said
        and the newest steps, with credentials masked.
        """

        scan = await self.get(vault_id, scan_id)
        live = self.runner.research is not None and self.runner.research.work(scan_id) is not None
        rows = await self._rows(select(ScanHypothesis).where(ScanHypothesis.scan_id == scan_id).order_by(ScanHypothesis.id))
        steps = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id).order_by(ScanResearchStep.id.desc()).limit(STEPS_TOLD))
        said = await self._rows(select(ScanResearchStep).where(ScanResearchStep.scan_id == scan_id, ScanResearchStep.kind.in_(('note', 'relay'))).order_by(ScanResearchStep.id))

        return {
            'scan_id':    scan_id,
            'status':     scan.status.value.lower(),
            'live':       live,
            'hypotheses': [self._told(self._shown(row, live)) for row in rows],
            'said':       [{'by': 'user' if step.kind == 'note' else 'agent', 'text': redact_text(step.why)} for step in said],
            'steps':      [{'hypothesis_id': step.hypothesis_id, 'kind': step.kind, 'why': redact_text(step.why), 'flow_id': step.flow_id} for step in reversed(steps)],
        }

    @staticmethod
    def _told(item: HypothesisRead) -> Dict[str, Any]:
        record = item.model_dump(mode='json', include={'id', 'statement', 'because', 'severity', 'url', 'state', 'reason', 'question', 'finding_id', 'evidence'}, exclude_none=True)

        return {key: redact_text(value) if isinstance(value, str) else value for key, value in record.items()}

    async def steer(self, vault_id: int, scan_id: int, text: Optional[str] = None, hypothesis_id: Optional[int] = None, action: Optional[str] = None) -> Dict[str, Any]:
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

        work = await self._work(vault_id, scan_id)
        research = self.runner.research

        if hypothesis_id is not None:
            row = await self._hypothesis(scan_id, hypothesis_id)

            if not await (research.pick if action == 'next' else research.drop)(work, row, by_agent=True):
                raise InvalidStateError('This hypothesis is being tested or already settled')

        if text is not None:
            await research.say(work, text, by_agent=True)

        self.session.expire_all()

        return await self.overview(vault_id, scan_id)

    @staticmethod
    def _shown(row: ScanHypothesis, live: bool) -> HypothesisRead:
        """
        A hypothesis; one a finished scan left half tested is unsettled.
        """

        read = HypothesisRead.model_validate(row)

        return read if live or row.state not in ('testing', 'checking') else read.model_copy(update={'state': 'inconclusive', 'reason': UNFINISHED})

    async def _rows(self, query: Any) -> List[Any]:
        return list((await self.session.execute(query)).scalars())

    async def _going(self, vault_id: int, scan_id: int) -> Any:
        """
        The running research of a scan.

        Raises:
            InvalidStateError: It is not going on.
        """

        refuse_agents('scans.research')
        
        return await self._work(vault_id, scan_id)

    async def _work(self, vault_id: int, scan_id: int) -> Any:
        await self.get(vault_id, scan_id)
        work = self.runner.research.work(scan_id) if self.runner.research is not None else None

        if work is None:
            raise InvalidStateError('The research of this scan is not running')

        return work

    async def _hypothesis(self, scan_id: int, hypothesis_id: int) -> ScanHypothesis:
        row = await self.session.get(ScanHypothesis, hypothesis_id)

        if row is None or row.scan_id != scan_id:
            raise NotFoundError('Hypothesis', hypothesis_id)

        return row

    async def say(self, vault_id: int, scan_id: int, text: str) -> ScanResearch:
        await self.runner.research.say(await self._going(vault_id, scan_id), text)

        return await self.read(vault_id, scan_id)

    async def change(self, vault_id: int, scan_id: int, hypothesis_id: int, action: str) -> ScanResearch:
        """
        Test a hypothesis next, or leave it out.

        Raises:
            InvalidStateError: It is settled already.
        """

        work = await self._going(vault_id, scan_id)
        row = await self._hypothesis(scan_id, hypothesis_id)
        research = self.runner.research

        if not await (research.pick(work, row) if action == 'next' else research.drop(work, row)):
            raise InvalidStateError('This hypothesis is being tested or already settled')

        self.session.expire_all()

        return await self.read(vault_id, scan_id)

    async def answer(self, vault_id: int, scan_id: int, hypothesis_id: int, text: str) -> ScanResearch:
        """
        Answer what a test asked.

        Raises:
            InvalidStateError: Nothing is asked.
        """

        work = await self._going(vault_id, scan_id)

        if not await self.runner.research.answer(work, await self._hypothesis(scan_id, hypothesis_id), text):
            raise InvalidStateError('This hypothesis does not wait for an answer')

        self.session.expire_all()

        return await self.read(vault_id, scan_id)
