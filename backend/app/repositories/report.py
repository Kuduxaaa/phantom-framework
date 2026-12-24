"""
Report and report section queries.
"""

from datetime import datetime, timezone
from typing import Dict, List, Sequence

from sqlalchemy import func, select, update

from app.models import Report, ReportSection
from app.repositories.base import BaseRepository


class ReportRepository(BaseRepository[Report]):
    """
    Data access for reports.
    """

    model = Report

    async def of_workspace(self) -> List[Report]:
        """
        A workspace's reports, most recently changed first.
        """

        return await self.all(
            select(Report)
            .order_by(func.coalesce(Report.updated_at, Report.created_at).desc(), Report.id.desc())
        )

    async def count_in(self) -> int:
        """
        Reports of a workspace.
        """

        return await self.count()

    async def touch(self, report: Report, actor: str) -> None:
        """
        Mark a report changed now by an actor (a section or comment
        changed).
        """

        await self.session.execute(update(Report).where(Report.id == report.id).values(actor=actor, updated_at=datetime.now(timezone.utc)))
        await self.session.refresh(report)


class ReportSectionRepository(BaseRepository[ReportSection]):
    """
    Data access for report sections.
    """

    model = ReportSection

    async def of_report(self, report_id: int) -> List[ReportSection]:
        """
        A report's sections in order.
        """

        return await self.all(
            select(ReportSection).where(ReportSection.report_id == report_id).order_by(ReportSection.position, ReportSection.id)
        )

    async def counts(self, report_ids: Sequence[int]) -> Dict[int, Dict[str, int]]:
        """
        Sections and finding sections per report, in one query.
        """

        if not report_ids:
            return {}

        result = await self.session.execute(
            select(ReportSection.report_id, ReportSection.kind, func.count())
            .where(ReportSection.report_id.in_(list(report_ids)))
            .group_by(ReportSection.report_id, ReportSection.kind)
        )

        found: Dict[int, Dict[str, int]] = {}

        for report_id, kind, count in result.all():
            entry = found.setdefault(int(report_id), {'sections': 0, 'findings': 0})
            entry['sections'] += int(count)

            if kind == 'finding':
                entry['findings'] += int(count)

        return found

    async def renumber(self, ordered: Sequence[ReportSection]) -> None:
        """
        Set positions 0, 1, 2... in the given order; only moved sections
        change.
        """

        now = datetime.now(timezone.utc)

        for position, section in enumerate(ordered):
            if section.position != position:
                section.position = position
                section.updated_at = now

        await self.session.flush()
