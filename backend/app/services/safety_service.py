"""
The emergency stop, carried out (`docs/design/engagement-safety.md`).

Stopping cancels queued and running scans, ends the turns of operation
plans a model carries out, pauses every running Intruder
attack through its own lifecycle (status, place and announcement as for
a user's Pause), cancels Repeater sends in flight, then records the stop
so every active entry point refuses until it is lifted.
"""

from typing import Any, Dict, Optional

from sqlalchemy import select

from app.core.exceptions import InvalidStateError
from app.models import Attack
from app.models.attack import AttackStatus
from app.runtime.container import Container
from app.services.base import BaseService
from app.services.intruder import IntruderServices


class SafetyService(BaseService):
    """
    Stop and resume all active work.
    """

    def __init__(self, session: Any, container: Container):
        super().__init__(session, container.bus)

        self.container = container

    async def pause_attacks(self) -> int:
        """
        Pause every running attack; one that finished meanwhile is skipped.
        """

        rows = (await self.session.execute(select(Attack.id).where(Attack.status == AttackStatus.RUNNING.value))).scalars().all()
        control = IntruderServices(self.session, self.bus, self.container.intruder).control
        paused = 0

        for attack_id in rows:
            try:
                await control.pause(attack_id)
                paused += 1

            except InvalidStateError:
                continue

        return paused

    async def halt(self, reason: Optional[str]) -> Dict[str, Any]:
        """
        Stop everything now and keep it stopped.

        Returns:
            The emergency stop state, with what was stopped.
        """

        stopped = {
            'scans':    await self.container.runner.cancel_all(),
            'attacks':  await self.pause_attacks(),
            'repeater': self.container.repeater.cancel_all(),
            'access':   self.container.access.cancel_all(),
            'recon':    await self.container.recon.cancel_all(),
            'browser':  await self.container.drive.halt(),
            'autopilot': await self.container.autopilot.cancel_all(),
            'plans':    await self.container.plan_drive.cancel_all(),
        }

        state = await self.container.safety.halt(reason, stopped)

        # After the stop is on, so a slow Docker cannot hold it up.
        await self.container.operations.close_all()

        return state

    async def resume(self) -> Dict[str, Any]:
        """
        Lift the emergency stop; paused attacks stay paused until resumed.
        """

        return await self.container.safety.resume()
