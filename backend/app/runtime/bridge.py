"""
The Agent Bridge of a running workstation: restart recovery at start,
then a periodic sweep (expired leases, deadlines and approvals, event
retention, persisting workspace contexts) until stop.

Every step runs in its own unit of work and logs instead of raising, so a
database that is not migrated yet (or a transient lock) never stops the
backend; the next sweep tries again.
"""

import asyncio

from typing import Dict, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.runtime.agents import AgentRuntime
from app.runtime.bridge_state import BridgeState
from app.services.bridge import BridgeServices
from app.utils.logger import logger


class BridgeRuntime:
    """
    Bridge background work.

    Attributes:
        state: Window contexts and open text streams.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, agents: AgentRuntime):
        self.state = BridgeState()
        self._session_factory = session_factory
        self._bus = bus
        self._agents = agents
        self._task: Optional[asyncio.Task] = None
        self._failing = False

    def services(self, session: AsyncSession) -> BridgeServices:
        """
        The Bridge services bound to a session.
        """

        return BridgeServices(session, self._bus, self._agents, self.state)

    async def start(self) -> None:
        """
        Recover, then start sweeping.
        """

        await self.recover()

        self._task = asyncio.get_running_loop().create_task(self._sweep_forever())

    @property
    def sweeping(self) -> bool:
        """
        Whether the sweep task is alive.
        """

        return self._task is not None and not self._task.done()

    async def stop(self) -> None:
        """
        Stop sweeping and persist the last contexts.
        """

        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

        await self.flush()

    async def recover(self) -> Optional[Dict[str, int]]:
        """
        Restart recovery (`app.services.bridge.sweeps`).
        """

        try:
            async with self._session_factory() as session:
                counts = await self.services(session).sweeps.recover()

        except SQLAlchemyError:
            logger.warning('Cannot recover Bridge tasks; is the database migrated?', exc_info=True)

            return None

        if counts['tasks_requeued'] or counts['tasks_paused'] or counts['messages_failed']:
            logger.info('Bridge recovery: %d tasks requeued, %d sensitive tasks paused, %d streams failed', counts['tasks_requeued'], counts['tasks_paused'], counts['messages_failed'])

        return counts

    async def sweep(self) -> Optional[Dict[str, int]]:
        """
        One sweep and one context flush.
        """

        try:
            async with self._session_factory() as session:
                counts = await self.services(session).sweeps.sweep()

        except SQLAlchemyError:
            if not self._failing:
                logger.warning('Bridge sweep failed; retrying every sweep (logged once)', exc_info=True)

            self._failing = True

            return None

        self._failing = False

        await self.flush()

        return counts

    async def flush(self) -> int:
        """
        Persist the last context of the workspace that changed.
        """

        try:
            async with self._session_factory() as session:
                return await self.services(session).context.flush()

        except SQLAlchemyError:
            logger.warning('Cannot persist workspace contexts', exc_info=True)

            return 0

    async def _sweep_forever(self) -> None:
        """
        Sweep every `BRIDGE_SWEEP_SECONDS` until cancelled.
        """

        while True:
            await asyncio.sleep(self._agents.settings.BRIDGE_SWEEP_SECONDS)
            await self.sweep()
