"""
Which scans research, with which model, and what the user tells them
while they run.
"""

from typing import Any, Dict, Optional

from app.config import Settings
from app.core.events import EventBus
from app.core.exceptions import PhantomError
from app.engines.base import ScanContext
from app.models import ScanHypothesis
from app.runtime.agents import AgentRuntime
from app.runtime.providers import ProviderRuntime
from app.runtime.research.sender import Site
from app.runtime.research.work import EVENT, Limits, ResearchHalt, Work
from app.services.scan_research_model import chosen
from app.utils.logger import logger


SKIPPED = {
    'agent':     'Adaptive research is left out: an agent started this scan, and only you can hand it to a model',
    'no_model':  'Adaptive research is left out: no model is chosen for scans',
    'model_off': 'Adaptive research is left out: its model was changed, turned off or removed. Choose it again in New scan',
}


class ResearchRuntime:
    """
    The research stage of the scans of this process.

    Attributes:
        works: The research going on, by scan.
    """

    def __init__(self, sessions: Any, bus: EventBus, settings: Settings, providers: ProviderRuntime, agents: AgentRuntime, safety: Any, engagement: Any, oob: Any = None):
        self.sessions = sessions
        self.bus = bus
        self.settings = settings
        self.providers = providers
        self.agents = agents
        self.safety = safety
        self.engagement = engagement
        self.oob = oob
        self.works: Dict[int, Work] = {}

    async def run(self, site: Site, context: ScanContext) -> Dict[str, Any]:
        """
        Research one scan. Whatever goes wrong here ends this stage and
        never the scan.
        """

        async with self.sessions() as session:
            choice = await chosen(session)

        reason = 'agent' if site.agent else choice.missing

        if reason is not None:
            await context.log(SKIPPED[reason], 'info' if reason != 'model_off' else 'warn')

            return {'status': 'skipped', 'reason': reason}

        options = context.config.get('research') or {}
        limits = Limits(int(options.get('max_requests', 200)), int(options.get('max_minutes', 45)), int(options.get('max_tokens', 1_000_000)))
        objective = (options.get('objective') or '').strip()
        work = self.works[site.scan_id] = Work(self, site, context, choice.provider, choice.model, limits, objective=objective, oob=self.oob)

        try:
            return await work.carry()

        except ResearchHalt as error:
            return await self.failed(work, str(error))

        except PhantomError as error:
            return await self.failed(work, error.message)

        except Exception as error:
            logger.exception('Research of scan %s failed', site.scan_id)

            return await self.failed(work, f'Something broke on our side ({type(error).__name__})')

        finally:
            self.works.pop(site.scan_id, None)

    async def failed(self, work: Work, reason: str) -> Dict[str, Any]:
        await work.context.log(f'Adaptive research stopped: {reason}', 'warn')

        return {**await work.summary(), 'status': 'failed', 'error': reason}

    def work(self, scan_id: int) -> Optional[Work]:
        return self.works.get(scan_id)

    async def say(self, work: Work, text: str, by_agent: bool = False) -> None:
        """
        Something the user, or an agent they let steer, tells the
        research; read before its next step.
        """

        await work.step('relay' if by_agent else 'note', text)
        work.steered = True
        work.nudge.set()
        await work.announce()

    async def pick(self, work: Work, row: ScanHypothesis, by_agent: bool = False) -> bool:
        """
        Test this one next.
        """

        if not await work.mark(row.id, ('open',), priority=0):
            return False

        await work.step('pick', 'The agent asked to test this next' if by_agent else 'You asked to test this next', None, row.id)
        await work.announce()

        return True

    async def drop(self, work: Work, row: ScanHypothesis, by_agent: bool = False) -> bool:
        """
        Leave this one out; a test of it that is going on ends.
        """

        reason = 'The agent left it out' if by_agent else 'You left it out'

        if not await work.mark(row.id, ('open', 'testing', 'needs_input', 'checking'), state='dropped', reason=reason):
            return False

        await work.step('verdict', reason, 'dropped', row.id)

        if work.current == row.id and work.handle is not None:
            work.handle.job.cancel()

        work.nudge.set()
        await work.announce()

        return True

    async def answer(self, work: Work, row: ScanHypothesis, text: str) -> bool:
        """
        Answer what a test asked; it goes on next.
        """

        if not await work.mark(row.id, ('needs_input',), state='open', answer=text, priority=0):
            return False

        await work.step('answer', text, None, row.id)
        work.nudge.set()
        await work.announce()

        return True


__all__ = ['EVENT', 'ResearchRuntime', 'Site']
