"""
Attack queries.

Counters are changed with single UPDATE statements (`sent = sent + n`),
so the writer of a running attack and a pause or cancel in the API never
overwrite each other's columns.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy import and_, exists, func, select, update
from sqlalchemy.orm import aliased

from app.models import Attack, AttackResult, AttackStatus
from app.repositories.base import BaseRepository


class AttackRepository(BaseRepository[Attack]):
    """
    Data access for attacks.
    """

    model = Attack

    async def for_vault(self, vault_id: int, status: Optional[str] = None, limit: int = 200) -> List[Attack]:
        """
        A vault's attacks, newest first.

        Args:
            vault_id: Owning vault.
            status: Only attacks in this status.
            limit: Most attacks returned.

        Returns:
            Attacks.
        """

        query = select(Attack).where(Attack.vault_id == vault_id).order_by(Attack.id.desc()).limit(limit)

        if status is not None:
            query = query.where(Attack.status == status)

        return await self.all(query)

    async def running_in_vault(self, vault_id: int) -> int:
        """
        Number of running attacks in a vault.
        """

        return await self.count(Attack.vault_id == vault_id, Attack.status == AttackStatus.RUNNING.value)

    async def running_ids(self) -> List[int]:
        """
        Ids of every attack stored as running.
        """

        result = await self.session.execute(select(Attack.id).where(Attack.status == AttackStatus.RUNNING.value))

        return [int(row[0]) for row in result.all()]

    async def set_status(self, attack_id: int, status: AttackStatus, expected: Optional[List[AttackStatus]] = None, **values: Any) -> bool:
        """
        Change an attack's status with one statement.

        Args:
            attack_id: Attack primary key.
            status: New status.
            expected: Change only from one of these statuses.
            **values: Other columns to set.

        Returns:
            True when a row changed.
        """

        query = update(Attack).where(Attack.id == attack_id)

        if expected:
            query = query.where(Attack.status.in_([item.value for item in expected]))

        result = await self.session.execute(query.values(status=status.value, **values))

        return result.rowcount > 0

    async def add_counts(self, attack_id: int, sent: int, errors: int, matched: int) -> bool:
        """
        Add finished results to an attack's counters.

        Returns:
            False when the attack no longer exists.
        """

        result = await self.session.execute(
            update(Attack)
            .where(Attack.id == attack_id)
            .values(sent=Attack.sent + sent, errors=Attack.errors + errors, matched=Attack.matched + matched)
        )

        return result.rowcount > 0

    async def set_values(self, attack_id: int, **values: Any) -> None:
        """
        Set columns of an attack with one statement.
        """

        await self.session.execute(update(Attack).where(Attack.id == attack_id).values(**values))

    async def first_gap(self, attack_id: int) -> int:
        """
        The lowest request index without a result: where an interrupted
        attack resumes.
        """

        has_zero = await self.session.execute(
            select(func.count()).select_from(AttackResult).where(AttackResult.attack_id == attack_id, AttackResult.idx == 0)
        )

        if not has_zero.scalar_one():
            return 0

        following = aliased(AttackResult)

        gap = await self.session.execute(
            select(func.min(AttackResult.idx + 1))
            .where(AttackResult.attack_id == attack_id, AttackResult.idx >= 0)
            .where(~exists().where(and_(following.attack_id == attack_id, following.idx == AttackResult.idx + 1)))
        )

        return int(gap.scalar_one() or 0)

    async def pause_running(self, reason: str) -> List[Dict[str, Any]]:
        """
        Mark every running attack paused, each to resume at its first gap.

        Args:
            reason: Stored in `error`.

        Returns:
            [{id, vault_id}] of the attacks paused.
        """

        paused: List[Dict[str, Any]] = []

        for attack in await self.all(select(Attack).where(Attack.status == AttackStatus.RUNNING.value)):
            await self.set_values(attack.id, status=AttackStatus.PAUSED.value, error=reason, next_index=await self.first_gap(attack.id))
            paused.append({'id': attack.id, 'vault_id': attack.vault_id})

        return paused
