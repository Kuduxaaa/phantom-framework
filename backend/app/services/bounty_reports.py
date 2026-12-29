"""
The researcher's own reports on a platform (`docs/guides/programs.md`,
"Reports"): synced read-only, kept with the platform's id, link and own
state value, and linked to the local finding they came from. Nothing is
ever submitted or changed on the platform. User only.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy import select, update

from app.core.bounty.types import parse_time
from app.core.clock import utc_now
from app.core.exceptions import NotFoundError
from app.models import ExternalReport, Finding, Target
from app.schemas.bounty import ExternalReportRead, ReportSyncResult
from app.core.exceptions import InvalidValueError
from app.services.bounty_runs import RunRecorder
from app.services.bounty_service import EVENT, BountyService
from app.services.guards import user_only


class BountyReportService(BountyService):
    """
    Sync, list and link external reports.
    """

    async def read_report(self, row: ExternalReport) -> ExternalReportRead:
        linked = (await self.session.execute(select(Finding.id).where(Finding.external_report_id == row.id))).scalars().all()

        return ExternalReportRead.model_validate(row).model_copy(update={'finding_ids': list(linked)})

    async def sync_reports(self, account_id: int) -> ReportSyncResult:
        """
        Read the account's reports; new ones are added, known ones take
        the platform's current state. Reports are never deleted here.
        """

        user_only('Syncing reports')

        account = await self.account(account_id)
        run = RunRecorder(self, account, 'reports')

        try:
            reports = await self.call(account, lambda provider: provider.reports())

        except InvalidValueError as error:
            await run.failed(error)
            raise

        existing = {row.provider_id: row for row in (await self.session.execute(select(ExternalReport).where(ExternalReport.account_id == account.id))).scalars().all()}
        added = changed = 0

        for report in reports:
            values = {
                'title': report.title[:500], 'state': report.state[:48], 'url': report.url[:500], 'program_handle': report.program_handle,
                'severity': report.severity, 'reported_at': parse_time(report.created_at), 'closed_at': parse_time(report.closed_at),
                'raw': report.raw, 'synced_at': utc_now(),
            }
            row = existing.get(report.provider_id)

            if row is None:
                self.session.add(ExternalReport(account_id=account.id, provider=account.provider, provider_id=report.provider_id, **values))
                added += 1
                continue

            if row.state != values['state']:
                changed += 1

            for key, value in values.items():
                setattr(row, key, value)

        await self.commit()
        await self.announce(EVENT, {'action': 'reports_synced', 'account_id': account.id})
        await run.done({'added': added, 'state_changes': changed, 'total': len(reports)})

        return ReportSyncResult(added=added, state_changes=changed, total=len(reports))

    async def activity(self, report_id: int) -> Dict[str, Any]:
        """
        A synced report's details and activity, read now from the platform
        and not stored.
        """

        user_only('Reading report activity')

        row = await self.session.get(ExternalReport, report_id)

        if row is None:
            raise NotFoundError('Report', report_id)

        account = await self.account(row.account_id)

        return await self.offered(account, 'report_activity', lambda provider: provider.report_activity(row.provider_id))

    async def reports(self, state: Optional[str] = None, program: Optional[str] = None, account_id: Optional[int] = None) -> List[ExternalReportRead]:
        """
        Synced reports, newest first.
        """

        user_only('Reading reports')

        query = select(ExternalReport)

        if state:
            query = query.where(ExternalReport.state == state)

        if program:
            query = query.where(ExternalReport.program_handle == program)

        if account_id is not None:
            query = query.where(ExternalReport.account_id == account_id)

        rows = (await self.session.execute(query.order_by(ExternalReport.reported_at.desc().nulls_last(), ExternalReport.id.desc()))).scalars().all()

        return [await self.read_report(row) for row in rows]

    async def link(self, finding_id: int, report_id: Optional[int]) -> Optional[ExternalReportRead]:
        """
        Link a finding of a workspace to an external report, or unlink it
        (`report_id` None). A report may stand for several findings.

        Raises:
            NotFoundError: The finding is not in the workspace, or the report
                is unknown.
        """

        user_only('Linking a finding to a report')

        finding = (await self.session.execute(
            select(Finding).join(Target, Target.id == Finding.target_id).where(Finding.id == finding_id)
        )).scalar_one_or_none()

        if finding is None:
            raise NotFoundError('Finding', finding_id)

        report = None

        if report_id is not None:
            report = await self.session.get(ExternalReport, report_id)

            if report is None:
                raise NotFoundError('External report', report_id)

        await self.session.execute(update(Finding).where(Finding.id == finding.id).values(external_report_id=report_id))
        await self.commit()
        await self.announce('finding.updated', {'id': finding.id, 'external_report_id': report_id})

        return await self.read_report(report) if report is not None else None
