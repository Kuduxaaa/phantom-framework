"""
Data access for recon runs.
"""

from typing import List

from sqlalchemy import delete, func, select, update

from app.models import ReconRun, ReconStatus
from app.repositories.base import BaseRepository


class ReconRunRepository(BaseRepository[ReconRun]):
    """
    Queries on `recon_runs`.
    """

    model = ReconRun

    async def running(self) -> int:
        """
        How many runs of a workspace are going.
        """

        return await self.count(ReconRun.status == ReconStatus.RUNNING.value)

    async def stop_running(self, reason: str) -> int:
        """
        End runs a previous process left going.
        """

        result = await self.session.execute(
            update(ReconRun)
            .where(ReconRun.status == ReconStatus.RUNNING.value)
            .values(status=ReconStatus.STOPPED.value, error=reason, finished_at=func.now())
            .execution_options(synchronize_session=False)
        )

        return int(result.rowcount or 0)

    async def archive_urls_of(self, host: str, limit: int) -> List[str]:
        """
        Addresses the host's most recent finished recon run found in a
        public web archive, notable and parameterized ones first, as the
        archive step already ordered them; empty when no completed run
        named this host, or its archive step found or kept none.
        """

        row = (await self.session.execute(
            select(ReconRun.result)
            .where(ReconRun.host == host, ReconRun.status == ReconStatus.COMPLETED.value)
            .order_by(ReconRun.id.desc())
            .limit(1)
        )).scalars().first()

        if not row:
            return []

        urls = (row.get('archive') or {}).get('urls') or []

        return [str(item['url']) for item in urls[:limit] if isinstance(item, dict) and item.get('url')]

    async def prune(self, keep: int) -> None:
        """
        Drop the oldest finished runs of a workspace past `keep`.
        """

        old = (await self.session.execute(
            select(ReconRun.id).where(ReconRun.status != ReconStatus.RUNNING.value).order_by(ReconRun.id.desc()).offset(keep)
        )).scalars().all()

        if old:
            await self.session.execute(delete(ReconRun).where(ReconRun.id.in_(old)))
