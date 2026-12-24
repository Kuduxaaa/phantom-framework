"""
Report snapshot and reviewer comment queries.
"""

from typing import Dict, List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import defer

from app.models import ReportComment, ReportSnapshot
from app.repositories.base import BaseRepository


class ReportSnapshotRepository(BaseRepository[ReportSnapshot]):
    """
    Data access for report snapshots. Snapshots are only ever added.
    """

    model = ReportSnapshot

    async def history(self, report_id: int) -> List[ReportSnapshot]:
        """
        A report's snapshots without document or Markdown, newest first.
        """

        return await self.all(
            select(ReportSnapshot)
            .options(defer(ReportSnapshot.document), defer(ReportSnapshot.markdown))
            .where(ReportSnapshot.report_id == report_id)
            .order_by(ReportSnapshot.number.desc())
        )

    async def final_for(self, report_id: int) -> Optional[ReportSnapshot]:
        """
        The report's newest snapshot taken at finalisation, with its stored
        document; None when the report was never finalised.
        """

        rows = await self.all(
            select(ReportSnapshot)
            .where(ReportSnapshot.report_id == report_id, ReportSnapshot.reason == 'final')
            .order_by(ReportSnapshot.number.desc())
            .limit(1)
        )

        return rows[0] if rows else None

    async def last_number(self, report_id: int) -> int:
        """
        The newest snapshot number of a report, 0 for none.
        """

        result = await self.session.execute(select(func.max(ReportSnapshot.number)).where(ReportSnapshot.report_id == report_id))

        return int(result.scalar_one() or 0)

    async def count_for(self, report_id: int) -> int:
        """
        Snapshots kept for a report.
        """

        return await self.count(ReportSnapshot.report_id == report_id)

    async def counts(self, report_ids: Sequence[int]) -> Dict[int, int]:
        """
        Snapshots per report, in one query.
        """

        if not report_ids:
            return {}

        result = await self.session.execute(
            select(ReportSnapshot.report_id, func.count()).where(ReportSnapshot.report_id.in_(list(report_ids))).group_by(ReportSnapshot.report_id)
        )

        return {int(report_id): int(count) for report_id, count in result.all()}


class ReportCommentRepository(BaseRepository[ReportComment]):
    """
    Data access for reviewer comments.
    """

    model = ReportComment

    async def of_report(self, report_id: int, section_id: Optional[int] = None, resolved: Optional[bool] = None) -> List[ReportComment]:
        """
        A report's comments, oldest first, optionally of one section or
        resolution state.
        """

        query = select(ReportComment).where(ReportComment.report_id == report_id).order_by(ReportComment.id)

        if section_id is not None:
            query = query.where(ReportComment.section_id == section_id)

        if resolved is not None:
            query = query.where(ReportComment.resolved.is_(resolved))

        return await self.all(query)

    async def count_for(self, report_id: int) -> int:
        """
        Comments of a report.
        """

        return await self.count(ReportComment.report_id == report_id)

    async def open_counts(self, report_ids: Sequence[int]) -> Dict[int, int]:
        """
        Unresolved comments per report, in one query.
        """

        if not report_ids:
            return {}

        result = await self.session.execute(
            select(ReportComment.report_id, func.count())
            .where(ReportComment.report_id.in_(list(report_ids)), ReportComment.resolved.is_(False))
            .group_by(ReportComment.report_id)
        )

        return {int(report_id): int(count) for report_id, count in result.all()}
