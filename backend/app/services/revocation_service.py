"""
Revoking a token stops its agents' running work
(`docs/design/engagement-safety.md`, slice B).

The token service already withdraws the agents' Bridge work and closes
their streams. This adds the traffic they started: running Intruder
attacks pause at their place (through their own lifecycle, so the user
can resume them) and queued or running scans are cancelled. Rotating a
token does not stop anything: the agent continues with the new one.
"""

from typing import Any, Dict

from sqlalchemy import select

from app.core.exceptions import InvalidStateError
from app.models import Attack, Scan
from app.models.attack import AttackStatus
from app.models.scan import ACTIVE_STATUSES
from app.repositories.agent import AgentRepository
from app.runtime.container import Container
from app.services.base import BaseService
from app.services.agents.access import REVOKED_EVENT
from app.services.intruder import IntruderServices
from app.utils.logger import logger


class RevocationService(BaseService):
    """
    Stop the running work of a revoked token's agents.
    """

    def __init__(self, session: Any, container: Container):
        super().__init__(session, container.bus)

        self.container = container

    async def stop_work_of(self, token_id: int) -> Dict[str, int]:
        """
        Pause the attacks and cancel the scans of a token's agents.

        Returns:
            {attacks, scans} stopped.
        """

        agent_ids = [agent.id for agent in await AgentRepository(self.session).of_token(token_id)]

        if not agent_ids:
            return {'attacks': 0, 'scans': 0}

        attacks = (await self.session.execute(select(Attack.id).where(Attack.agent_id.in_(agent_ids), Attack.status == AttackStatus.RUNNING.value))).scalars().all()
        scans = (await self.session.execute(select(Scan.id).where(Scan.agent_id.in_(agent_ids), Scan.status.in_(ACTIVE_STATUSES)))).scalars().all()

        control = IntruderServices(self.session, self.bus, self.container.intruder).control
        paused = 0

        for attack_id in attacks:
            try:
                await control.pause(attack_id)
                paused += 1

            except InvalidStateError:
                continue

        cancelled = 0

        for scan_id in scans:
            if await self.container.runner.cancel(scan_id):
                cancelled += 1

        return {'attacks': paused, 'scans': cancelled}


async def follow_revocations(container: Container) -> None:
    """
    Stop the work of every token revoked by the user, as it happens.
    """

    subscription = container.bus.subscribe()

    try:
        async for event in subscription:
            if event.type != REVOKED_EVENT or event.data.get('reason') == 'rotated' or not isinstance(event.data.get('id'), int):
                continue

            try:
                async with container.session_factory() as session:
                    stopped = await RevocationService(session, container).stop_work_of(event.data['id'])

                if stopped['attacks'] or stopped['scans']:
                    logger.info('Token %d revoked: paused %d attacks, cancelled %d scans', event.data['id'], stopped['attacks'], stopped['scans'])

            except Exception:
                logger.warning('Could not stop the work of revoked token %s', event.data.get('id'), exc_info=True)

    finally:
        container.bus.unsubscribe(subscription)
