"""
The provider runtime of a running workstation: it answers the user's
messages in provider conversations (`app.services.providers.turns`).

It listens to the Bridge hub like an open Bridge stream: whenever the
event log changes (and at least every few seconds) it starts a turn for
each provider conversation with queued user messages (one turn per
conversation at a time), wakes running turns (approvals decided) and
cancels a turn at once when its task was cancelled or ended (Stop).

At start, open tasks of provider agents left by a previous process are
cancelled (`restart`): a turn is never resumed silently. Every step logs
instead of raising, so a database that is not migrated yet never stops
the backend.
"""

import asyncio

from typing import Any, Mapping, Optional, Set

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.bridge.protocol import Delivery
from app.core.bridge.tasks import FINAL, OPEN, TaskState
from app.core.events import EventBus
from app.models import Agent, AgentConversation, AgentMessage, AgentTask, AiProvider
from app.runtime.agents import AgentRuntime
from app.runtime.bridge import BridgeRuntime
from app.runtime.provider_state import ProviderState, TurnHandle
from app.services.providers.turns.bridge_ops import TURN_TYPES, TurnBridge
from app.services.providers.turns.tools import ProviderTools
from app.services.providers.turns.turn import Turn, TurnDeps
from app.services.web_service import can_search
from app.utils.logger import logger


SCAN_SECONDS = 5.0

THROTTLE_SECONDS = 0.2


class ProviderRuntime:
    """
    Provider turns of this process.

    Attributes:
        state: Ports, adapters, tools and running turns.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, agents: AgentRuntime, bridge: BridgeRuntime, settings: Settings):
        self.state = ProviderState(settings)
        self._session_factory = session_factory
        self._bus = bus
        self._agents = agents
        self._bridge = bridge
        self._task: Optional[asyncio.Task] = None
        self._failing = False

    def bind(self, server: Any, requirements: Mapping[str, Any], proxy_port=None) -> None:
        """
        Give providers the MCP registry and the live proxy port.
        """

        self.state.tools = ProviderTools(server, requirements, () if can_search(self.state.settings) else ('web_search',))

        if proxy_port is not None:
            self.state.proxy_port = proxy_port

    def deps(self) -> TurnDeps:
        """
        What a turn uses.
        """

        bridge = TurnBridge(self._session_factory, self._bus, self._agents, self._bridge.state)

        return TurnDeps(self._session_factory, self._bus, self._agents, self.state, bridge, self.launch)

    async def start(self) -> None:
        """
        Cancel what a previous process left open, then watch.
        """

        await self.recover()

        self._task = asyncio.get_running_loop().create_task(self._watch())

    async def stop(self) -> None:
        """
        Stop watching and cancel the running turns.
        """

        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

        jobs = [handle.job for handle in self.state.turns.values() if handle.job is not None]

        for job in jobs:
            job.cancel()

        await asyncio.gather(*jobs, return_exceptions=True)

    async def recover(self) -> int:
        """
        Cancel open tasks of provider agents (`restart`).
        """

        try:
            async with self._session_factory() as session:
                query = select(AgentTask.id).join(Agent, Agent.id == AgentTask.assigned_agent_id).where(
                    Agent.connection_type == 'provider',
                    AgentTask.state.in_([state.value for state in OPEN]),
                )
                ids = list((await session.execute(query)).scalars().all())

        except SQLAlchemyError:
            logger.warning('Cannot recover provider turns; is the database migrated?', exc_info=True)

            return 0

        bridge = self.deps().bridge

        for task_id in ids:
            try:
                await bridge.cancel_task(task_id, 'restart')

            except Exception:
                logger.warning('Could not cancel provider task %d after a restart', task_id, exc_info=True)

        return len(ids)

    async def scan(self) -> int:
        """
        Start turns for waiting messages; stop turns whose task ended.

        Returns:
            Turns started.
        """

        try:
            async with self._session_factory() as session:
                waiting = await self.waiting(session)
                ended = await self.ended(session)

        except SQLAlchemyError:
            if not self._failing:
                logger.warning('Provider scan failed; retrying (logged once)', exc_info=True)

            self._failing = True

            return 0

        self._failing = False

        for conversation_id in ended:
            handle = self.state.turns.get(conversation_id)

            if handle is not None and handle.job is not None:
                handle.job.cancel()

        started = 0

        for conversation_id, provider_id in waiting:
            if conversation_id not in self.state.turns:
                self.launch(conversation_id, provider_id)
                started += 1

        self.state.wake_all()

        return started

    async def waiting(self, session: AsyncSession) -> Set[tuple]:
        """
        (conversation, provider) pairs with queued user messages.
        """

        query = (
            select(AgentConversation.id, AiProvider.id)
            .join(AgentMessage, AgentMessage.conversation_id == AgentConversation.id)
            .join(AiProvider, AiProvider.agent_id == AgentConversation.agent_id)
            .where(AgentMessage.sender_kind == 'user', AgentMessage.delivery == Delivery.QUEUED.value, AgentMessage.type.in_(TURN_TYPES), AgentConversation.scan_id.is_(None), AgentConversation.parent_id.is_(None))
            .distinct()
        )

        return {(row[0], row[1]) for row in (await session.execute(query)).all()}

    async def ended(self, session: AsyncSession) -> Set[int]:
        """
        Running turns whose task is final or paused.
        """

        tasks = {handle.task_id: handle.conversation_id for handle in self.state.turns.values() if handle.task_id is not None}

        if not tasks:
            return set()

        stopped = [state.value for state in FINAL] + [TaskState.PAUSED.value]
        query = select(AgentTask.id).where(AgentTask.id.in_(list(tasks)), AgentTask.state.in_(stopped))

        return {tasks[task_id] for task_id in (await session.execute(query)).scalars().all()}

    def launch(self, conversation_id: int, provider_id: int, role: Optional[Any] = None) -> TurnHandle:
        """
        Run one turn in the background, as an agent's or a scan's work with `role`.
        """

        handle = TurnHandle(conversation_id=conversation_id, provider_id=provider_id, role=role)
        self.state.turns[conversation_id] = handle
        handle.job = asyncio.get_running_loop().create_task(self._run(Turn(self.deps(), handle), handle))

        return handle

    async def _run(self, turn: Turn, handle: TurnHandle) -> None:
        """
        Run a turn; a failure is logged (without content) and fails its task.
        """

        try:
            await turn.run()

        except asyncio.CancelledError:
            pass

        except Exception as error:
            logger.warning('Provider turn in conversation %d failed: %s', handle.conversation_id, type(error).__name__, exc_info=True)
            await self._failed(turn, type(error).__name__)

        finally:
            self.state.turns.pop(handle.conversation_id, None)
            self._agents.hub.notify()

    async def _failed(self, turn: Turn, name: str) -> None:
        """
        Fail the task of a turn that raised.
        """

        turn.handle.failure = f'The turn failed ({name})'

        if turn.task is None or turn.principal is None:
            return

        try:
            await turn.bridge.fail(turn.principal, turn.task[0], turn.task[1], 'internal_error', f'The turn failed ({name})')

        except Exception:
            logger.debug('Task of a failed provider turn could not be failed', exc_info=True)

    async def _watch(self) -> None:
        """
        Scan on every Bridge change and at least every `SCAN_SECONDS`.
        """

        with self._agents.hub.listen() as listener:
            while True:
                await self.scan()
                await listener.wait(SCAN_SECONDS)
                listener.drain()
                await asyncio.sleep(THROTTLE_SECONDS)
