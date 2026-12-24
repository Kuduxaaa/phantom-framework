"""
Recording how a run ended.

The final status is written with a conditional UPDATE (only from
`running`), so it never overwrites a pause or cancel the user made in
the meantime; the resume point is written either way. Then one
`attack.updated` event carries the final counts.
"""

from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.models import AttackStatus
from app.repositories import AttackRepository


def now() -> datetime:
    """
    The current time in UTC.
    """

    return datetime.now(timezone.utc)


async def record(
    session_factory: async_sessionmaker[AsyncSession],
    bus:             EventBus,
    attack_id:       int,
    status:          Optional[AttackStatus],
    expected:        List[AttackStatus],
    action:          str,
    **values:        Any,
) -> None:
    """
    Store the outcome of a run and announce it.

    Args:
        session_factory: Database session factory.
        bus: Event bus.
        attack_id: Attack primary key.
        status: New status, or None to keep the stored one.
        expected: Statuses the change applies to.
        action: Event action (`completed`, `paused`, `cancelled`, `failed`).
        **values: Other columns to set.
    """

    async with session_factory() as session:
        repository = AttackRepository(session)

        changed = status is not None and await repository.set_status(attack_id, status, expected, **values)

        if not changed and 'next_index' in values:
            await repository.set_values(attack_id, next_index=values['next_index'])

        await session.commit()
        attack = await repository.get(attack_id)

    if attack is None:
        return

    data = {
        'id':         attack.id,
        'status':     attack.status,
        'total':      attack.total,
        'sent':       attack.sent,
        'errors':     attack.errors,
        'matched':    attack.matched,
        'next_index': attack.next_index,
        'rate':       None,
        'error':      attack.error,
    }

    await bus.emit('attack.updated', {'action': action, 'attack': data})
