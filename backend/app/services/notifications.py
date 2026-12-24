"""
In-app notifications (`docs/guides/notifications.md`).

`notify` records one meaningful change. An unread notification with the
same key updated within `THROTTLE` takes the repeat (its count grows
and its text becomes the latest) instead of a new one, so a noisy source
never floods the list. Each write also drops read notifications older
than `KEEP_READ` and unread ones older than `KEEP_UNREAD`. During quiet
hours (`QUIET_KEY`) a new notification is held until they end: it is
not shown, counted or announced before then.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from sqlalchemy import delete, func, or_, select, update

from app.core.notifications.quiet import held_until
from app.models.notification import Notification
from app.repositories import AppSettingRepository
from app.schemas.notification import NotificationRead, QuietHours
from app.services.base import BaseService
from app.services.setting_service import SettingService


EVENT = 'notification.updated'

THROTTLE = timedelta(hours=1)

KEEP_READ = timedelta(days=30)

KEEP_UNREAD = timedelta(days=90)

QUIET_KEY = 'notifications.quiet'

KINDS = ('new_findings', 'regression', 'scope_widened', 'scope_narrowed', 'new_assets', 'scan_failed')


def now() -> datetime:
    return datetime.now(timezone.utc)


async def notify(session: Any, bus: Any, kind: str, title: str, body: Optional[str], link: Optional[str], key: str) -> int:
    """
    Record a change, folding a repeat into the recent unread one with
    the same key; the notification id.
    """

    moment = now()
    setting = await AppSettingRepository(session).get_by_key(QUIET_KEY)
    hold = held_until(setting.value if setting is not None else None, moment)
    existing = (await session.execute(
        select(Notification).where(Notification.dedupe_key == key, Notification.read_at.is_(None), Notification.updated_at >= moment - THROTTLE).order_by(Notification.id.desc()).limit(1)
    )).scalar_one_or_none()

    if existing is not None:
        existing.count += 1
        existing.title, existing.body, existing.link, existing.updated_at = title[:200], body, link, moment
        row = existing
    else:
        row = Notification(kind=kind, title=title[:200], body=body, link=link, dedupe_key=key[:200], created_at=moment, updated_at=moment, held_until=hold)
        session.add(row)

    await session.execute(delete(Notification).where(or_(
        (Notification.read_at.is_not(None)) & (Notification.updated_at < moment - KEEP_READ),
        Notification.updated_at < moment - KEEP_UNREAD,
    )))
    await session.commit()

    if bus is not None and (row.held_until is None or row.held_until <= moment):
        await bus.emit(EVENT, {'id': row.id, 'kind': kind})

    return row.id


def shown() -> Any:
    """
    Notifications not held by quiet hours.
    """

    return or_(Notification.held_until.is_(None), Notification.held_until <= now())


class NotificationService(BaseService):
    """
    List and mark notifications.
    """

    async def list(self, unread: Optional[bool] = None, limit: int = 100) -> List[NotificationRead]:
        query = select(Notification).where(shown())

        if unread is True:
            query = query.where(Notification.read_at.is_(None))
        elif unread is False:
            query = query.where(Notification.read_at.is_not(None))

        rows = (await self.session.execute(query.order_by(Notification.updated_at.desc(), Notification.id.desc()).limit(limit))).scalars().all()

        return [NotificationRead.model_validate(row) for row in rows]

    async def unread_count(self) -> int:
        return (await self.session.execute(select(func.count()).select_from(Notification).where(Notification.read_at.is_(None), shown()))).scalar_one()

    async def mark_read(self, ids: Optional[List[int]]) -> int:
        """
        Mark notifications read (every unread one when `ids` is None).
        """

        query = update(Notification).where(Notification.read_at.is_(None))

        if ids is not None:
            query = query.where(Notification.id.in_(ids))

        result = await self.session.execute(query.values(read_at=now()))
        await self.commit()
        await self.announce(EVENT, {'action': 'read'})

        return result.rowcount or 0

    async def quiet(self) -> QuietHours:
        setting = await AppSettingRepository(self.session).get_by_key(QUIET_KEY)

        return QuietHours.model_validate(setting.value if setting is not None else {})

    async def set_quiet(self, payload: QuietHours) -> QuietHours:
        """
        Pause notifications until a moment and set the daily window.
        """

        await SettingService(self.session, self.bus).set(QUIET_KEY, payload.model_dump(mode='json'))

        return payload
