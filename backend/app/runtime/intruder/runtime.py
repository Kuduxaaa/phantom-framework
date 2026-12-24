"""
The Intruder executor of the workstation.

Holds the running attacks and the global rate bucket.
Services decide (status, quotas, policy) and then tell the runtime to
launch, pause or cancel; the runtime owns everything that happens on the
network. `lock` serialises those decisions, so two starts cannot both
pass the per-workspace running quota.

On start, attacks a previous process left `running` are marked `paused`
at their first missing result, with the reason in `error`; they are
never resumed automatically. On stop, running attacks are stopped and
marked paused the same way.
"""

import asyncio

from typing import Any, Dict, Optional, Tuple

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.intruder.limits import GLOBAL_RATE, STOP_GRACE
from app.core.proxy.capture_budget import MemoryBudget
from app.repositories import AttackRepository
from app.runtime.intruder.rate import TokenBucket
from app.runtime.intruder.run import AttackRun
from app.utils.logger import logger


RESTART_REASON = 'Interrupted: Phantom restarted while the attack was running; resume it to continue'


class IntruderRuntime:
    """
    Running attacks and their shared limits.

    Attributes:
        lock: Serialises lifecycle decisions.
        bucket: Global rate bucket shared by every attack.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        bus:             EventBus,
        budget:          MemoryBudget,
        api_prefix:      str,
    ):
        self._session_factory = session_factory
        self._bus = bus
        self._budget = budget
        self._api_prefix = api_prefix
        self._runs: Dict[int, AttackRun] = {}
        self.safety: Optional[Any] = None
        self.engagement: Optional[Any] = None
        self.settings: Optional[Any] = None

        self.lock = asyncio.Lock()
        self.bucket = TokenBucket(GLOBAL_RATE)

    async def recover(self) -> None:
        """
        Mark attacks left running by a previous process paused.
        """

        try:
            async with self._session_factory() as session:
                paused = await AttackRepository(session).pause_running(RESTART_REASON)
                await session.commit()

        except SQLAlchemyError:
            logger.warning('Cannot recover interrupted attacks', exc_info=True)

            return

        if paused:
            logger.info('Paused %d attacks interrupted by a restart', len(paused))

    def launch(self, attack_id: int, agent: bool) -> None:
        """
        Run an attack stored as running. A previous run of the same attack
        that is still finishing its requests in flight ends first.

        Args:
            attack_id: Attack primary key.
            agent: An agent started it (the agent guard applies).
        """

        previous = self._runs.get(attack_id)
        after = previous.task if previous is not None and previous.task is not None and not previous.task.done() else None

        run = AttackRun(
            session_factory = self._session_factory,
            bus             = self._bus,
            attack_id       = attack_id,
            agent           = agent,
            budget          = self._budget,
            global_bucket   = self.bucket,
            api_prefix      = self._api_prefix,
            engagement      = self.engagement,
            settings        = self.settings,
        )

        self._runs[attack_id] = run
        run.start(after)
        run.task.add_done_callback(lambda _task: self._forget(run))

    def pause(self, attack_id: int) -> None:
        """
        Stop issuing requests; those in flight finish.
        """

        run = self._runs.get(attack_id)

        if run is not None:
            run.stop('pause')

    def cancel(self, attack_id: int) -> None:
        """
        Stop issuing and abandon the requests in flight.
        """

        run = self._runs.get(attack_id)

        if run is not None:
            run.stop('cancel')

    async def stop(self, attack_id: int) -> None:
        """
        Cancel an attack's run and wait until it has ended.
        """

        run = self._runs.get(attack_id)

        if run is None or run.task is None:
            return

        run.stop('cancel')

        await asyncio.gather(run.task, return_exceptions=True)

    def rate(self, attack_id: int) -> Optional[float]:
        """
        Requests per second an attack achieves now, None when not running.
        """

        run = self._runs.get(attack_id)

        if run is None or run.reason is not None:
            return None

        return run.meter.rate()

    def active(self, attack_id: int) -> bool:
        """
        Whether a run of an attack is still sending or writing.
        """

        run = self._runs.get(attack_id)

        return run is not None and run.task is not None and not run.task.done()

    def live(self, attack_id: int) -> Tuple[Optional[float], bool]:
        """
        (achieved rate, active) of an attack.
        """

        return self.rate(attack_id), self.active(attack_id)

    async def close(self) -> None:
        """
        Stop every run; running attacks are marked paused.
        """

        runs = [run for run in self._runs.values() if run.task is not None and not run.task.done()]

        for run in runs:
            run.stop('shutdown')

        if runs:
            await asyncio.wait([run.task for run in runs], timeout=STOP_GRACE)

        await self.recover()

    def _forget(self, run: AttackRun) -> None:
        """
        Drop an ended run, unless a newer run of the attack replaced it.
        """

        if self._runs.get(run.attack_id) is run:
            del self._runs[run.attack_id]
