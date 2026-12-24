"""
The scheduled refresh of session profiles' login recipes
(`docs/guides/session-profiles.md`): every minute, each recipe with
`refresh_minutes` that the user has run and that is due signs in again.
A failure pauses that recipe's refresh (`SessionLoginService.run`).
"""

import asyncio

from datetime import datetime, timezone
from typing import Any

from app.services.session_login import SessionLoginService
from app.utils.logger import logger


TICK_SECONDS = 60


async def refresh_due(session_factory: Any, bus: Any, settings: Any) -> int:
    """
    Run every due recipe once; returns how many ran.
    """

    async with session_factory() as session:
        due = [row.id for row in await SessionLoginService(session, bus, settings).due(datetime.now(timezone.utc))]

    for profile_id in due:
        try:
            async with session_factory() as session:
                result = await SessionLoginService(session, bus, settings).run(profile_id, scheduled=True)

            logger.info('Session profile %d refreshed by its login recipe: %s', profile_id, 'signed in' if result.ok else 'stopped')

        except Exception:
            logger.warning('Session profile %d could not be refreshed', profile_id, exc_info=True)

    return len(due)


async def follow_session_refresh(session_factory: Any, bus: Any, settings: Any) -> None:
    """
    Refresh due recipes every minute until cancelled.
    """

    while True:
        await asyncio.sleep(TICK_SECONDS)

        try:
            await refresh_due(session_factory, bus, settings)

        except asyncio.CancelledError:
            raise

        except Exception:
            logger.warning('Scheduled session refresh failed', exc_info=True)
