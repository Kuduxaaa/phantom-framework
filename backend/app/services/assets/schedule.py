"""
Scheduled asset inventory sync (`docs/guides/assets.md`, "Scheduled
sync"): every `ASSET_SYNC_MINUTES` (0 turns it off) the workspace's
inventory reads what is new in its recorded research, exactly as Sync
does. It is passive: it reads the workspace's own history, scans and
findings and sends nothing to any target. A workspace whose sync fails is
logged and tried again next time. Newly observed assets raise one
notification (`docs/guides/notifications.md`).
"""

from typing import Any

from app.core.background import every
from app.services.assets.sync_service import AssetSyncService
from app.services.notifications import notify
from app.utils.logger import logger


async def sync_all(session_factory: Any, bus: Any) -> bool:
    """
    Sync the inventory once; whether it worked.
    """

    try:
        async with session_factory() as session:
            result = await AssetSyncService(session, bus).sync()

            if result.created:
                await notify(session, bus, 'new_assets', f'{result.created} new asset{"s" if result.created != 1 else ""} observed', 'Found by the scheduled sync of recorded research; review them in Assets.', '/assets?review=discovered', 'assets')

    except Exception:
        logger.exception('Scheduled asset sync failed')

        return False

    return True


async def follow_asset_sync(session_factory: Any, bus: Any, minutes: int) -> None:
    """
    Sync the inventory every so many minutes.
    """

    await every(minutes * 60, lambda: sync_all(session_factory, bus), 'Scheduled asset sync failed')
