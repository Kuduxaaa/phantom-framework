"""
Scan retention (`docs/guides/scans.md`, "Retention"): how long finished
scans are kept. By default they are kept forever. With `days` set,
finished scans whose end is older than that are deleted, except the
newest `keep_latest` of each target, so Compare always has something to
compare with. Findings are never deleted with their scan; they are
detached, as when a scan is deleted by hand. Queued, running and paused
scans are never touched. Changing the policy is the user's decision.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.background import every
from app.core.exceptions import PermissionDeniedError
from app.models import Scan, ScanStatus
from app.repositories import AppSettingRepository
from app.schemas.scan import ScanRetention
from app.services.setting_service import SettingService
from app.utils.logger import logger


KEY = 'scans.retention'

FINISHED = (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)

EVERY = timedelta(hours=6)


async def policy(session: Any) -> ScanRetention:
    setting = await AppSettingRepository(session).get_by_key(KEY)

    return ScanRetention.model_validate(setting.value if setting is not None else {})


async def set_policy(session: Any, bus: Any, payload: ScanRetention) -> ScanRetention:
    if in_agent_call():
        raise PermissionDeniedError('Scan retention is a decision for the user', details={'action': 'scan_retention'})

    await SettingService(session, bus).set(KEY, payload.model_dump(mode='json'))

    return payload


def expired(scans: List[Scan], retention: ScanRetention, moment: datetime) -> List[Scan]:
    """
    The finished scans the policy removes: older than the cutoff and not
    among the newest `keep_latest` of their target.
    """

    if retention.days is None:
        return []

    cutoff = moment - timedelta(days=retention.days)
    newest: Dict[int, int] = {}
    chosen: List[Scan] = []

    for scan in sorted(scans, key=lambda item: (item.completed_at or item.created_at or moment), reverse=True):
        rank = newest.get(scan.target_id, 0)
        newest[scan.target_id] = rank + 1
        ended = scan.completed_at or scan.created_at

        if ended is not None and ended.tzinfo is None:
            ended = ended.replace(tzinfo=timezone.utc)

        if rank >= retention.keep_latest and ended is not None and ended < cutoff:
            chosen.append(scan)

    return chosen


async def prune_in(session: Any, bus: Any, moment: Optional[datetime] = None) -> int:
    """
    Apply the policy once in `session`; how many scans were deleted.
    """

    moment = moment or datetime.now(timezone.utc)
    retention = await policy(session)

    if retention.days is None:
        return 0

    scans = (await session.execute(select(Scan).where(Scan.status.in_(FINISHED)))).scalars().all()
    doomed = expired(list(scans), retention, moment)

    for scan in doomed:
        await session.delete(scan)

    await session.commit()

    if doomed and bus is not None:
        await bus.emit('scan.retention', {'deleted': len(doomed)})

    return len(doomed)


async def prune(session_factory: Any, bus: Any, moment: Optional[datetime] = None) -> int:
    async with session_factory() as session:
        return await prune_in(session, bus, moment)


async def follow_scan_retention(session_factory: Any, bus: Any) -> None:
    """
    Apply the retention policy every few hours.
    """

    async def apply() -> None:
        removed = await prune(session_factory, bus)

        if removed:
            logger.info('Scan retention removed %s finished scans', removed)

    await every(EVERY.total_seconds(), apply, 'Scan retention failed')
