"""
Scan queries.
"""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import selectinload

from app.models import Scan, ScanStatus, Target
from app.models.scan import ACTIVE_STATUSES
from app.repositories.base import BaseRepository


REMEMBERED_SCANS = 20


class ScanRepository(BaseRepository[Scan]):
    """
    Data access for scans.
    """

    model = Scan

    async def list_all(
        self,
        target_id: Optional[int] = None,
        status:    Optional[ScanStatus] = None,
        limit:     int = 200,
    ) -> List[Scan]:
        """
        List the scans of a workspace, newest first.

        Args:
            target_id: Restrict to one target.
            status: Restrict to one status.
            limit: Maximum number of scans.

        Returns:
            Scans with their target loaded.
        """

        query = (
            select(Scan)
            .join(Target, Scan.target_id == Target.id)
            .options(selectinload(Scan.target))
            .order_by(Scan.id.desc())
            .limit(limit)
        )

        if target_id is not None:
            query = query.where(Scan.target_id == target_id)

        if status is not None:
            query = query.where(Scan.status == status)

        return await self.all(query)

    async def get_with_target(self, scan_id: int) -> Optional[Scan]:
        """
        Fetch one scan with its target and workspace eagerly loaded.

        Args:
            scan_id: Scan primary key.

        Returns:
            The scan or None.
        """

        query = (
            select(Scan)
            .where(Scan.id == scan_id)
            .options(selectinload(Scan.target))
        )

        result = await self.session.execute(query)

        return result.scalars().first()

    async def overlaps(self, scan_id: int, since: datetime, until: datetime) -> bool:
        """Whether another run could have written history in this time window."""

        query = select(Scan.id).where(
            Scan.id != scan_id,
            Scan.started_at < until,
            or_(Scan.completed_at.is_(None), Scan.completed_at >= since),
        ).limit(1)
        return await self.session.scalar(query) is not None

    async def session_enders(self, target_id: int) -> List[str]:
        """
        Addresses that ended the session of the target's last scans.
        """

        result = await self.session.execute(
            select(Scan.result_summary['ends_session'])
            .where(Scan.target_id == target_id)
            .order_by(Scan.id.desc())
            .limit(REMEMBERED_SCANS)
        )

        return sorted({str(address) for (found,) in result.all() for address in found or []})

    async def list_active(self) -> List[Scan]:
        """
        List every scan that has not reached a terminal status.

        Returns:
            Queued, running and paused scans.
        """

        return await self.list(Scan.status.in_(ACTIVE_STATUSES), order_by=(Scan.id,))
