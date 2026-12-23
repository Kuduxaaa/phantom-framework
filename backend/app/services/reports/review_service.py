"""
Review use cases: reviewer comments, the status lifecycle and snapshots.

draft → in_review → final; in_review and final go back to draft. Making
a report final validates it (blocking errors refuse unless `force`),
freezes it in a snapshot and locks it; reopening unlocks it. An agent
changes the status only with the `reports.update` grant. Comments may be added to a final report; they never change its
content.
"""

from dataclasses import replace
from typing import List, Optional

from sqlalchemy import select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError
from app.core.reports.document import checksum, document_from
from app.core.reports.kinds import ReportStatus, can_move
from app.core.reports.limits import MAX_COMMENTS_PER_REPORT, MAX_SNAPSHOTS_PER_REPORT
from app.core.reports.markdown import RenderOptions, render_markdown
from app.models import Report, ReportSnapshot, ReportStatusEvent
from app.schemas.reports import (
    CommentCreate,
    CommentRead,
    CommentUpdate,
    ReportRead,
    SnapshotCreate,
    SnapshotRead,
    SnapshotSummary,
    StatusChange,
    StatusEventRead,
)
from app.services.reports.access import current_actor
from app.services.reports.render_service import ReportRenderService, validation_read
from app.services.reports.report_service import ReportService
from app.services.reports.views import comment_read, snapshot_read, snapshot_summary, utcnow


class ReportReviewService(ReportRenderService):
    """
    Comments, status and snapshots of a report.
    """

    async def comment_list(self, vault_id: int, report_id: int, section_id: Optional[int], resolved: Optional[bool]) -> List[CommentRead]:
        """
        A report's comments, oldest first.

        Raises:
            NotFoundError: The report is not in the vault.
        """

        report = await self.owned(vault_id, report_id)

        return [comment_read(item) for item in await self.comments.of_report(report.id, section_id, resolved)]

    async def comment_add(self, vault_id: int, report_id: int, payload: CommentCreate) -> CommentRead:
        """
        Add a reviewer comment, by the user or an agent.

        Raises:
            NotFoundError: The report or section is not found.
            InvalidValueError: The report holds 2,000 comments.
        """

        report = await self.owned(vault_id, report_id)

        if payload.section_id is not None:
            await self.section(report, payload.section_id)

        if await self.comments.count_for(report.id) >= MAX_COMMENTS_PER_REPORT:
            raise InvalidValueError(f'A report holds at most {MAX_COMMENTS_PER_REPORT:,} comments', details={'limit': MAX_COMMENTS_PER_REPORT})

        comment = await self.comments.create({'report_id': report.id, 'section_id': payload.section_id, 'author': current_actor(), 'body': payload.body})

        await self.commit()
        await self.changed('comment_created', report)

        return comment_read(comment)

    async def comment_change(self, vault_id: int, report_id: int, comment_id: int, payload: CommentUpdate) -> CommentRead:
        """
        Edit a comment's text, resolve or reopen it.

        Raises:
            NotFoundError: The report or comment is not found.
        """

        report = await self.owned(vault_id, report_id)
        comment = await self.comment(report, comment_id)
        changes = {}

        if payload.body is not None:
            changes['body'] = payload.body

        if payload.resolved is not None:
            changes['resolved'] = payload.resolved
            changes['resolved_at'] = utcnow() if payload.resolved else None

        await self.comments.update(comment, changes)
        await self.commit()
        await self.changed('comment_updated', report)

        return comment_read(comment)

    async def comment_remove(self, vault_id: int, report_id: int, comment_id: int) -> None:
        """
        Delete a comment.

        Raises:
            NotFoundError: The report or comment is not found.
        """

        report = await self.owned(vault_id, report_id)

        await self.comments.delete(await self.comment(report, comment_id))
        await self.commit()
        await self.changed('comment_deleted', report)

    async def freeze(self, report: Report, reason: str, label: Optional[str]) -> ReportSnapshot:
        """
        Store the report as it renders now. Not committed.

        Raises:
            InvalidValueError: The report holds 200 snapshots.
        """

        if await self.snapshots.count_for(report.id) >= MAX_SNAPSHOTS_PER_REPORT:
            raise InvalidValueError(f'A report keeps at most {MAX_SNAPSHOTS_PER_REPORT} snapshots', details={'limit': MAX_SNAPSHOTS_PER_REPORT})

        number = await self.snapshots.last_number(report.id) + 1
        document = replace(await self.document(report), snapshot=number)
        markdown = render_markdown(document, RenderOptions())

        return await self.snapshots.create({
            'report_id':   report.id,
            'number':      number,
            'reason':      reason,
            'label':       label,
            'status':      report.status,
            'title':       report.title,
            'document':    document.to_dict(),
            'markdown':    markdown,
            'checksum':    checksum(markdown),
            'size':        len(markdown.encode('utf-8')),
            'finding_ids': [item.id for item in document.findings],
            'actor':       current_actor(),
            'created_at':  utcnow(),
        })

    async def snapshot_create(self, vault_id: int, report_id: int, payload: SnapshotCreate) -> SnapshotRead:
        """
        Freeze the report now, on demand.

        Raises:
            NotFoundError: The report is not in the vault.
            InvalidValueError: The snapshot bound is reached.
        """

        report = await self.owned(vault_id, report_id)
        snapshot = await self.freeze(report, 'manual', payload.label)

        await self.commit()
        await self.changed('snapshot_created', report)

        return self.shown(snapshot)

    async def snapshot_list(self, vault_id: int, report_id: int) -> List[SnapshotSummary]:
        """
        A report's snapshots, newest first.
        """

        report = await self.owned(vault_id, report_id)

        return [snapshot_summary(item) for item in await self.snapshots.history(report.id)]

    async def snapshot_get(self, vault_id: int, report_id: int, snapshot_id: int) -> SnapshotRead:
        """
        One snapshot with its Markdown.
        """

        return self.shown(await self.snapshot(await self.owned(vault_id, report_id), snapshot_id))

    def shown(self, snapshot: ReportSnapshot) -> SnapshotRead:
        """
        A snapshot as the caller may see it (`readable`).
        """

        frozen = document_from(snapshot.document)
        document = self.readable(frozen)
        read = snapshot_read(snapshot)

        return read if document is frozen else read.model_copy(update={'markdown': render_markdown(document, RenderOptions())})

    async def history(self, vault_id: int, report_id: int) -> List[StatusEventRead]:
        """
        The report's approval history: every status move, oldest first.
        """

        require(Resource.REPORTS, Action.READ, vault_id)

        report = await self.owned(vault_id, report_id)
        rows = (await self.session.execute(select(ReportStatusEvent).where(ReportStatusEvent.report_id == report.id).order_by(ReportStatusEvent.id))).scalars().all()

        return [StatusEventRead.model_validate(row) for row in rows]

    async def move(self, vault_id: int, report_id: int, payload: StatusChange) -> ReportRead:
        """
        Change a report's status.

        Raises:
            NotFoundError: The report is not in the vault.
            InvalidStateError: The transition is not allowed.
            PermissionDeniedError: An agent without `reports.update`.
            ConflictError: Finalising with blocking errors, without force.
        """

        report = await self.owned(vault_id, report_id)
        current = ReportStatus(report.status)
        wanted = payload.status

        if wanted == current:
            return await ReportService(self.session, self.bus).read(report)

        require(Resource.REPORTS, Action.UPDATE, vault_id)

        if not can_move(current, wanted):
            raise InvalidStateError(f'A {current.value} report cannot become {wanted.value}', details={'status': current.value, 'wanted': wanted.value})

        changes = {'status': wanted.value, 'actor': current_actor(), 'updated_at': utcnow()}

        if wanted == ReportStatus.FINAL:
            result = await self.check(report)

            if not result.ok and not payload.force:
                raise ConflictError(
                    'The report has blocking problems; fix them or finalise with force=true',
                    details = {'errors': [issue.model_dump(mode='json') for issue in validation_read(result).errors], 'confirm': 'force=true'},
                )

            changes['finalized_at'] = utcnow()
            report.status = wanted.value
            await self.freeze(report, 'final', None)

        await self.reports.update(report, changes)
        self.session.add(ReportStatusEvent(report_id=report.id, from_status=current.value, to_status=wanted.value, actor=current_actor(), forced=bool(payload.force and wanted == ReportStatus.FINAL), note=payload.note))
        await self.commit()
        await self.changed('status_changed', report)

        return await ReportService(self.session, self.bus).read(report)
