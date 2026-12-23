"""
Data access for access checks, their rows and expectations.
"""

from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import delete, func, select, update

from app.models import AccessCheck, AccessExpectation, AccessRow, AccessStatus
from app.repositories.base import BaseRepository


class AccessCheckRepository(BaseRepository[AccessCheck]):
    """
    Queries on `access_checks`.
    """

    model = AccessCheck

    async def newest(self, vault_id: int, limit: int) -> List[AccessCheck]:
        """
        A vault's checks, newest first.
        """

        return await self.list(AccessCheck.vault_id == vault_id, order_by=[AccessCheck.id.desc()], limit=limit)

    async def running(self, vault_id: int) -> int:
        """
        How many checks of a vault are running.
        """

        return await self.count(AccessCheck.vault_id == vault_id, AccessCheck.status == AccessStatus.RUNNING.value)

    async def set_values(self, check_id: int, **values: Any) -> None:
        """
        Write columns without loading the check.
        """

        await self.session.execute(update(AccessCheck).where(AccessCheck.id == check_id).values(**values).execution_options(synchronize_session=False))

    async def finish(self, check_id: int, status: AccessStatus, **values: Any) -> bool:
        """
        End a running check; one that ended already keeps its status.
        """

        result = await self.session.execute(
            update(AccessCheck)
            .where(AccessCheck.id == check_id, AccessCheck.status == AccessStatus.RUNNING.value)
            .values(status=status.value, finished_at=func.now(), **values)
            .execution_options(synchronize_session=False)
        )

        return bool(result.rowcount)

    async def stop_running(self, reason: str) -> int:
        """
        End checks a previous process left running.
        """

        result = await self.session.execute(
            update(AccessCheck)
            .where(AccessCheck.status == AccessStatus.RUNNING.value)
            .values(status=AccessStatus.STOPPED.value, error=reason, finished_at=func.now())
            .execution_options(synchronize_session=False)
        )

        return int(result.rowcount or 0)

    async def prune(self, vault_id: int, keep: int) -> None:
        """
        Drop the oldest finished checks of a vault past `keep`.
        """

        old = (await self.session.execute(
            select(AccessCheck.id).where(AccessCheck.vault_id == vault_id, AccessCheck.status != AccessStatus.RUNNING.value).order_by(AccessCheck.id.desc()).offset(keep)
        )).scalars().all()

        if old:
            await self.remove(old)

    async def remove(self, ids: Sequence[int]) -> None:
        """
        Delete checks with their rows.
        """

        await self.session.execute(delete(AccessRow).where(AccessRow.check_id.in_(ids)))
        await self.session.execute(delete(AccessCheck).where(AccessCheck.id.in_(ids)))


class AccessRowRepository(BaseRepository[AccessRow]):
    """
    Queries on `access_rows`.
    """

    model = AccessRow

    async def of(self, check_id: int) -> List[AccessRow]:
        """
        The rows of a check, in the order they are sent.
        """

        return await self.list(AccessRow.check_id == check_id, order_by=[AccessRow.position])

    async def by_key(self, check_id: Optional[int]) -> Dict[str, AccessRow]:
        """
        The rows of a check by request, for comparing two runs.
        """

        return {row.request_key: row for row in await self.of(check_id)} if check_id else {}


class AccessExpectationRepository(BaseRepository[AccessExpectation]):
    """
    Queries on `access_expectations`.
    """

    model = AccessExpectation

    async def of(self, vault_id: int) -> List[AccessExpectation]:
        """
        Every address marked in a vault, by host and path.
        """

        return await self.list(AccessExpectation.vault_id == vault_id, order_by=[AccessExpectation.host, AccessExpectation.pattern, AccessExpectation.method])

    async def find(self, vault_id: int, method: str, host: str, pattern: str) -> Optional[AccessExpectation]:
        """
        The expectation that covers a request, if there is one.
        """

        found = await self.list(
            AccessExpectation.vault_id == vault_id, AccessExpectation.method == method, AccessExpectation.host == host, AccessExpectation.pattern == pattern[:1024],
            limit = 1,
        )

        return found[0] if found else None
