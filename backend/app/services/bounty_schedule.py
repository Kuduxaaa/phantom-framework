"""
Scheduled scope refresh of watched programs (`docs/guides/programs.md`,
"Watching"): every ten minutes, each watched program whose scope was
last read more than `BOUNTY_REFRESH_HOURS` ago (0 turns this off) is
refreshed through the same path as Refresh scope, one at a time. A
program whose account is refused is skipped until the account works
again. Changes land in the scope inbox like manual refreshes; widening
changes still wait for adoption.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import or_, select

from app.core.background import every
from app.core.exceptions import PhantomError
from app.models import BountyAccount, BountyProgram
from app.services.bounty_service import BountyService
from app.utils.logger import logger


CHECK_SECONDS = 600


async def refresh_due(session_factory: Any, bus: Any, settings: Any, transport: Any = None, now: datetime | None = None) -> int:
    """
    Refresh every watched program that is due; how many were refreshed.
    """

    hours = int(getattr(settings, 'BOUNTY_REFRESH_HOURS', 0) or 0)

    if hours <= 0:
        return 0

    moment = now or datetime.now(timezone.utc)
    cutoff = moment - timedelta(hours=hours)

    async with session_factory() as session:
        due = (await session.execute(
            select(BountyProgram.id)
            .join(BountyAccount, BountyAccount.id == BountyProgram.account_id)
            .where(
                BountyProgram.watched.is_(True),
                BountyAccount.provider != 'manual',
                BountyProgram.listed.is_(True),
                BountyAccount.status.in_(('connected', 'unknown', 'unavailable')),
                or_(BountyProgram.scope_fetched_at.is_(None), BountyProgram.scope_fetched_at < cutoff),
            )
            .order_by(BountyProgram.scope_fetched_at.is_not(None), BountyProgram.scope_fetched_at)
        )).scalars().all()

    refreshed = 0

    for program_id in due:
        async with session_factory() as session:
            try:
                service = BountyService(session, bus, settings, transport=transport)
                service.trigger = 'schedule'
                await service.refresh_scope(program_id)
                refreshed += 1
            except PhantomError as error:
                logger.info('Scheduled refresh of program %s skipped: %s', program_id, error)

    return refreshed


async def follow_bounty_refresh(session_factory: Any, bus: Any, settings: Any, transport_of: Any = None) -> None:
    """
    Refresh watched programs every ten minutes.
    """

    await every(
        CHECK_SECONDS,
        lambda: refresh_due(session_factory, bus, settings, transport_of() if transport_of else None),
        'Scheduled program refresh failed',
    )
