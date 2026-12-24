"""
Stopping a workspace's running work when its testing is suspended
(`services/bounty_authorization.py`).

The engagement gate already refuses anything new once active testing
is off; this listener stops what was already running in that workspace:
queued and running scans are cancelled and running Intruder attacks are
paused through their own lifecycle, as the emergency stop does for every
workspace.
"""

import asyncio

from typing import Any

from sqlalchemy import select

from app.core.exceptions import InvalidStateError
from app.models import Attack, Scan, Target
from app.models.attack import AttackStatus
from app.models.scan import ACTIVE_STATUSES
from app.services.bounty_authorization import SUSPENDED
from app.services.intruder import IntruderServices
from app.utils.logger import logger


async def stop_workspace_work(container: Any) -> dict:
    """
    Cancel the workspace's active scans and pause its running attacks.

    Returns:
        How many scans and attacks were stopped.
    """

    async with container.session_factory() as session:
        scans = (await session.execute(
            select(Scan.id).join(Target, Target.id == Scan.target_id).where(Scan.status.in_(ACTIVE_STATUSES))
        )).scalars().all()
        attacks = (await session.execute(select(Attack.id).where(Attack.status == AttackStatus.RUNNING.value))).scalars().all()

    cancelled = 0

    for scan_id in scans:
        if await container.runner.cancel(scan_id):
            cancelled += 1

    paused = 0

    for attack_id in attacks:
        async with container.session_factory() as session:
            try:
                await IntruderServices(session, container.bus, container.intruder).control.pause(attack_id)
                paused += 1

            except InvalidStateError:
                continue

    return {'scans': cancelled, 'attacks': paused}


async def follow_suspensions(container: Any) -> None:
    """
    Stop a workspace's running work whenever its testing is suspended, until
    cancelled.
    """

    subscription = container.bus.subscribe()

    try:
        async for event in subscription:
            if event.type != SUSPENDED:
                continue

            try:
                stopped = await stop_workspace_work(container)
                logger.info('Testing suspended: stopped %s', stopped)

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.warning('Could not stop the running work', exc_info=True)

    finally:
        subscription.close()
