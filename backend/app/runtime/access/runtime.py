"""
The access-check executor: the running checks.

Like the Intruder executor, the service decides (status, quotas, the
emergency stop) and then tells the runtime to launch or cancel; the
runtime owns the background task that sends the requests. A check left
running by a previous process is marked stopped at startup and never
resumed on its own.
"""

import asyncio

from typing import Any, Dict, Iterable, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.pacing import Pace
from app.core.events import EventBus
from app.repositories import AccessCheckRepository
from app.runtime.access.run import AccessRun
from app.utils.logger import logger


RESTART_REASON = 'Interrupted: the workstation restarted while the check was running'


class AccessRuntime:
    """
    Running access checks.

    Attributes:
        lock: Serialises start decisions.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, api_prefix: str):
        self._session_factory = session_factory
        self._bus = bus
        self._api_prefix = api_prefix
        self._runs: Dict[int, AccessRun] = {}
        self.safety: Optional[Any] = None
        self.engagement: Optional[Any] = None
        self.settings: Optional[Any] = None

        self.lock = asyncio.Lock()

    async def recover(self) -> None:
        """
        Mark checks left running by a previous process stopped.
        """

        try:
            async with self._session_factory() as session:
                stopped = await AccessCheckRepository(session).stop_running(RESTART_REASON)
                await session.commit()

        except SQLAlchemyError:
            logger.warning('Cannot recover interrupted access checks', exc_info=True)

            return

        if stopped:
            logger.info('Stopped %d access checks interrupted by a restart', stopped)

    def launch(self, check_id: int, agent: bool) -> None:
        """
        Run a check stored as running.
        """

        previous = self._runs.get(check_id)

        if previous is not None and previous.task is not None and not previous.task.done():
            return

        run = AccessRun(self._session_factory, self._bus, self.settings, self.safety, self.engagement, self._api_prefix, check_id, agent)
        self._runs[check_id] = run
        run.start()
        run.task.add_done_callback(lambda _task: self._forget(run))

    async def run_blocking(self, check_id: int, agent: bool, pace: Optional[Pace] = None, gateway: Iterable[str] = ()) -> None:
        """
        Run a check to completion in the caller's task, rather than in a
        background task. Used when a scan runs an authorization sweep and
        needs its rows judged before it reports.
        """

        run = AccessRun(self._session_factory, self._bus, self.settings, self.safety, self.engagement, self._api_prefix, check_id, agent)
        run.pace = pace
        run.gateway = list(gateway)
        self._runs[check_id] = run

        try:
            await run._main()

        finally:
            self._forget(run)

    def cancel(self, check_id: int) -> bool:
        """
        Cancel a running check.
        """

        run = self._runs.get(check_id)

        if run is None or run.task is None or run.task.done():
            return False

        run.stop('cancel')

        return True

    def running(self, check_id: int) -> bool:
        """
        Whether a check's run is still sending.
        """

        run = self._runs.get(check_id)

        return run is not None and run.task is not None and not run.task.done()

    def cancel_all(self) -> int:
        """
        Cancel every running check (the emergency stop).
        """

        return sum(1 for check_id in list(self._runs) if self.cancel(check_id))

    async def close(self) -> None:
        """
        Stop every run; running checks are marked stopped.
        """

        runs = [run for run in self._runs.values() if run.task is not None and not run.task.done()]

        for run in runs:
            run.stop('shutdown')

        if runs:
            await asyncio.gather(*(run.task for run in runs), return_exceptions=True)

        await self.recover()

    def _forget(self, run: AccessRun) -> None:
        if self._runs.get(run.check_id) is run:
            del self._runs[run.check_id]
