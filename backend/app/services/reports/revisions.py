"""
Section history: keep a section's text before it changes, list the kept
versions and restore one.

A revision is the version being replaced. Edits by the same writer
within `BURST` of the last kept revision add nothing (the text before
the burst is already kept), so autosave while typing does not fill the
history; a change by someone else, or after a pause, keeps the version
it replaces. A restore always keeps the version it replaces, so it can
be undone. At most `KEEP` revisions per section, oldest dropped first.
"""

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy import delete, select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import NotFoundError
from app.models import ReportSection
from app.models.report_revision import ReportSectionRevision
from app.schemas.reports import SectionRead
from app.schemas.reports.revision import RevisionRead
from app.services.reports.access import current_actor
from app.services.reports.report_service import ReportService


BURST = timedelta(minutes=10)

KEEP = 50


def aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


class ReportRevisionService(ReportService):
    """
    Kept versions of report sections.
    """

    async def latest(self, section_id: int) -> Optional[ReportSectionRevision]:
        """
        The most recently kept version of a section.
        """

        return (await self.session.execute(
            select(ReportSectionRevision).where(ReportSectionRevision.section_id == section_id).order_by(ReportSectionRevision.id.desc()).limit(1)
        )).scalar_one_or_none()

    async def keep(self, section: ReportSection, title: str, body: str, always: bool = False) -> None:
        """
        Keep the section's current text before it becomes `title` and
        `body`. Nothing is kept when the text does not change, when it
        equals the last kept version, or (unless `always`) when the same
        writer is still within the burst of the last kept version.
        """

        if section.title == title and (section.body or '') == body:
            return

        last = await self.latest(section.id)
        now = datetime.now(timezone.utc)

        if last is not None and last.title == section.title and last.body == (section.body or ''):
            return

        if not always and last is not None and section.actor == current_actor() and now - aware(last.created_at) < BURST:
            return

        self.session.add(ReportSectionRevision(
            report_id  = section.report_id,
            section_id = section.id,
            title      = section.title,
            body       = section.body or '',
            actor      = section.actor or 'user',
            written_at = section.updated_at or section.created_at,
            created_at = now,
        ))
        await self.session.flush()

        stale = (await self.session.execute(
            select(ReportSectionRevision.id).where(ReportSectionRevision.section_id == section.id).order_by(ReportSectionRevision.id.desc()).offset(KEEP)
        )).scalars().all()

        if stale:
            await self.session.execute(delete(ReportSectionRevision).where(ReportSectionRevision.id.in_(stale)))

    async def list(self, report_id: int, section_id: int) -> List[RevisionRead]:
        """
        A section's kept versions, newest first.

        Raises:
            NotFoundError: The report or section is not found.
        """

        require(Resource.REPORTS, Action.READ)

        report = await self.owned(report_id)
        section = await self.section(report, section_id)
        rows = (await self.session.execute(
            select(ReportSectionRevision).where(ReportSectionRevision.section_id == section.id).order_by(ReportSectionRevision.id.desc())
        )).scalars().all()

        return [RevisionRead.model_validate(row) for row in rows]

    async def restore(self, report_id: int, section_id: int, revision_id: int) -> SectionRead:
        """
        Put a kept version back as the section's title and body.

        Raises:
            NotFoundError: The report, section or revision is not found.
            InvalidStateError: The report is final.
        """

        require(Resource.REPORTS, Action.UPDATE)

        report = await self.editable(report_id)
        section = await self.section(report, section_id)
        revision = await self.session.get(ReportSectionRevision, revision_id)

        if revision is None or revision.section_id != section.id:
            raise NotFoundError('Section revision', revision_id)

        await self.keep(section, revision.title, revision.body, always=True)
        await self.sections.update(section, {'title': revision.title, 'body': revision.body, 'actor': current_actor()})
        await self.touched(report)
        await self.commit()
        await self.changed('section_updated', report)

        return (await self.section_reads(report, [await self.section(report, section.id)]))[0]
