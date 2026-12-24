"""
Reading a scan's research, and steering it while the scan runs. Only the
user does either: an agent sees the findings, not the reasoning.
"""

from typing import Any, List

from sqlalchemy import func, select

from app.core.exceptions import InvalidStateError, NotFoundError
from app.models import Agent, AgentApproval, AgentConversation, AiUsage, ScanHypothesis, ScanResearchStep
from app.schemas.scan import ScanConfig
from app.schemas.scan_research import HypothesisRead, ResearchStepRead, ScanResearch
from app.services.agents.access import refuse_agents
from app.services.bridge.views import approval_read
from app.services.scan_service import ScanService


STEPS_SHOWN = 500

UNFINISHED = 'The scan ended before this was settled.'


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
