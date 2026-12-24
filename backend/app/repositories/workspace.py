"""
Workspace queries.
"""

from typing import Dict

from sqlalchemy import func, select

from app.core.findings.remediation import CLOSED
from app.models import Finding, Scan, Target, Workspace
from app.models.scan import ACTIVE_STATUSES
from app.repositories.base import BaseRepository


class WorkspaceRepository(BaseRepository[Workspace]):
    """
    Data access for workspace.
    """

    model = Workspace

    async def statistics(self) -> Dict[str, object]:
        """
        Aggregate counters of the research. Findings are counted while they
        are open, so a count agrees with the open-only counts elsewhere and
        a resolved finding does not keep a module badge lit.

        Returns:
            Target count, open finding counts per severity, active scan
            count and the timestamp of the most recent activity.
        """

        targets = await self.session.execute(
            select(func.count(Target.id))
        )

        severity_rows = await self.session.execute(
            select(Finding.severity, func.count(Finding.id))
            .join(Target, Finding.target_id == Target.id)
            .where(Finding.status.not_in(CLOSED))
            .group_by(Finding.severity)
        )

        active_scans = await self.session.execute(
            select(func.count(Scan.id))
            .join(Target, Scan.target_id == Target.id)
            .where(Scan.status.in_(ACTIVE_STATUSES))
        )

        last_finding = await self.session.execute(
            select(func.max(Finding.created_at))
            .join(Target, Finding.target_id == Target.id)
            .where(Finding.status.not_in(CLOSED))
        )

        last_scan = await self.session.execute(
            select(func.max(Scan.created_at))
            .join(Target, Scan.target_id == Target.id)
        )

        by_severity = {severity.value: count for severity, count in severity_rows.all()}
        activity = [moment for moment in (last_finding.scalar(), last_scan.scalar()) if moment]

        return {
            'targets':       int(targets.scalar_one()),
            'findings':      sum(by_severity.values()),
            'by_severity':   by_severity,
            'active_scans':  int(active_scans.scalar_one()),
            'last_activity': max(activity) if activity else None,
        }
