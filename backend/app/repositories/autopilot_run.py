"""
Data access for autopilot runs.
"""

from typing import List, Optional

from sqlalchemy import func, select, update
from sqlalchemy.orm import selectinload

from app.models import AutopilotRun, AutopilotStatus
from app.repositories.base import BaseRepository


class AutopilotRunRepository(BaseRepository[AutopilotRun]):
    """
    Queries on `autopilot_runs`.
    """

    model = AutopilotRun

    async def with_target(self, run_id: int) -> Optional[AutopilotRun]:
        """
        One run with its target eagerly loaded, by id.
        """

        query = select(AutopilotRun).where(AutopilotRun.id == run_id).options(selectinload(AutopilotRun.target))

        return (await self.session.execute(query)).scalars().first()

    async def list_all(self, target_id: Optional[int] = None) -> List[AutopilotRun]:
        """
        Runs with their target, newest first.

        Args:
            target_id: Restrict to one target.
        """

        conditions = [AutopilotRun.target_id == target_id] if target_id is not None else []
        query = select(AutopilotRun).where(*conditions).options(selectinload(AutopilotRun.target)).order_by(AutopilotRun.id.desc())

        return (await self.session.execute(query)).scalars().all()

    async def stop_running(self, reason: str) -> int:
        """
        End runs a previous process left going, same as a restart leaves
        a recon run or a scan: marked stopped, never silently resumed.
        """

        result = await self.session.execute(
            update(AutopilotRun)
            .where(AutopilotRun.status.in_((AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value)))
            .values(status=AutopilotStatus.STOPPED.value, error=reason, finished_at=func.now())
            .execution_options(synchronize_session=False)
        )

        return int(result.rowcount or 0)
