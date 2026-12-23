"""
Section use cases: add, change, remove, reorder, and refresh a finding
section from its finding. Every one is refused on a final report.
"""

from typing import List, Optional

from app.core.conflicts import changed_since
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.reports.guidance import written
from app.core.reports.kinds import SectionKind
from app.core.reports.limits import MAX_EVIDENCE_PER_FINDING, MAX_SECTIONS_PER_REPORT
from app.core.reports.templates import template_of
from app.models import Report
from app.schemas.reports import ReportRead, SectionCreate, SectionOrder, SectionRead, SectionUpdate
from app.services.reports.access import current_actor
from app.services.reports.report_service import ReportService
from app.services.reports.revisions import ReportRevisionService


def appended(body: str, text: str) -> str:
    """
    A body with text added as a new paragraph at its end.
    """

    return f'{body.rstrip()}\n\n{text}' if body.strip() else text


class ReportSectionService(ReportService):
    """
    Sections of a report.
    """

    async def one(self, report: Report, section_id: int) -> SectionRead:
        """
        One section resolved.
        """

        return (await self.section_reads(report, [await self.section(report, section_id)]))[0]

    async def add(self, vault_id: int, report_id: int, payload: SectionCreate) -> SectionRead:
        """
        Add a section at `position` (default: the end). A finding section
        needs a finding of the vault and takes its title by default.

        Raises:
            NotFoundError: The report is not in the vault.
            InvalidStateError: The report is final.
            InvalidValueError: Bounds, or a finding, request or note not
                in the vault.
        """

        report = await self.editable(vault_id, report_id)
        rows = await self.sections.of_report(report.id)

        if len(rows) >= MAX_SECTIONS_PER_REPORT:
            raise InvalidValueError(f'A report holds at most {MAX_SECTIONS_PER_REPORT} sections', details={'limit': MAX_SECTIONS_PER_REPORT})

        self.check_body(payload.body)

        title = payload.title

        if payload.kind == SectionKind.FINDING:
            if payload.finding_id is None:
                raise InvalidValueError('A finding section needs finding_id', details={'field': 'finding_id'})

            finding = (await self.chosen_findings(vault_id, [payload.finding_id]))[payload.finding_id]
            title = title or finding.title[:200]

        elif payload.finding_id is not None:
            raise InvalidValueError('Only finding sections take finding_id', details={'field': 'finding_id'})

        await self.check_flows(vault_id, payload.evidence_flow_ids)

        if payload.note_id is not None:
            notes = await self.check_notes(vault_id, [payload.note_id])
            title = title or notes[payload.note_id][:200]

        section = await self.sections.create({
            'report_id':         report.id,
            'kind':              payload.kind.value,
            'position':          len(rows),
            'title':             title or payload.kind.value.capitalize(),
            'body':              payload.body,
            'included':          payload.included,
            'finding_id':        payload.finding_id,
            'note_id':           payload.note_id,
            'evidence_flow_ids': payload.evidence_flow_ids,
            'actor':             current_actor(),
        })

        order = list(rows)
        order.insert(min(payload.position, len(order)) if payload.position is not None else len(order), section)

        await self.sections.renumber(order)
        await self.touched(report)
        await self.commit()
        await self.changed('section_created', report)

        return await self.one(report, section.id)

    async def change(
        self,
        vault_id:   int,
        report_id:  int,
        section_id: int,
        payload:    SectionUpdate,
        append:     Optional[str] = None,
    ) -> SectionRead:
        """
        Change a section; `append` adds a paragraph to the stored body
        (agents' drafts). Omitted fields are unchanged.

        Raises:
            NotFoundError: The report or section is not found.
            InvalidStateError: The report is final.
            InvalidValueError: Bounds, or a request or note not in the
                vault.
        """

        report = await self.editable(vault_id, report_id)
        section = await self.section(report, section_id)
        changes = payload.model_dump(exclude_unset=True)
        base = changes.pop('base_updated_at', None)
        resolve = bool(changes.pop('resolve_conflict', False))

        if base is not None and (changes.get('title') is not None or changes.get('body') is not None) and changed_since(section.updated_at, base):
            raise ConflictError(
                'This section changed since you started editing it',
                details = {'reason': 'stale', 'updated_at': section.updated_at.isoformat() if section.updated_at else None, 'actor': section.actor},
            )

        if append is not None and 'body' in changes:
            raise InvalidValueError('Send body or append, not both', details={'field': 'append'})

        if append is not None:
            changes['body'] = appended(written(section.body), append)

        if changes.get('body') is not None:
            self.check_body(changes['body'])

        for field in ('title', 'body', 'included'):
            if field in changes and changes[field] is None:
                changes.pop(field)

        if changes.get('evidence_flow_ids') is not None:
            await self.check_flows(vault_id, changes['evidence_flow_ids'])

        elif 'evidence_flow_ids' in changes:
            changes['evidence_flow_ids'] = []

        if changes.get('note_id') is not None:
            await self.check_notes(vault_id, [changes['note_id']])

        await ReportRevisionService(self.session, self.bus).keep(section, changes.get('title', section.title), changes.get('body', section.body or ''), always=resolve)
        await self.sections.update(section, {**changes, 'actor': current_actor()})
        await self.touched(report)
        await self.commit()
        await self.changed('section_updated', report)

        return await self.one(report, section.id)

    async def remove(self, vault_id: int, report_id: int, section_id: int) -> None:
        """
        Delete a section and its comments.

        Raises:
            NotFoundError: The report or section is not found.
            InvalidStateError: The report is final.
        """

        report = await self.editable(vault_id, report_id)
        section = await self.section(report, section_id)

        await self.sections.delete(section)
        await self.sections.renumber(await self.sections.of_report(report.id))
        await self.touched(report)
        await self.commit()
        await self.changed('section_deleted', report)

    async def reorder(self, vault_id: int, report_id: int, payload: SectionOrder) -> ReportRead:
        """
        Put the sections in a new order; every section id exactly once.

        Raises:
            NotFoundError: The report is not in the vault.
            InvalidStateError: The report is final.
            InvalidValueError: The ids are not the report's sections.
        """

        report = await self.editable(vault_id, report_id)
        rows = {row.id: row for row in await self.sections.of_report(report.id)}
        current = set(rows)

        if set(payload.section_ids) != current or len(payload.section_ids) != len(current):
            raise InvalidValueError(
                'Send every section id of the report exactly once',
                details = {'field': 'section_ids', 'missing': sorted(current - set(payload.section_ids)), 'unknown': sorted(set(payload.section_ids) - current)},
            )

        await self.sections.renumber([rows[section_id] for section_id in payload.section_ids])
        await self.touched(report)
        await self.commit()
        await self.changed('sections_reordered', report)

        return await self.read(report)

    async def refresh(self, vault_id: int, report_id: int, section_id: int) -> SectionRead:
        """
        Bring a finding section in line with its finding: its title
        becomes the finding's current title, and requests newly linked to
        the finding (its text, notes about it) are added to the evidence.
        The finding's fields are always read live; this changes only what
        the section stores.

        Raises:
            NotFoundError: The report or section is not found.
            InvalidStateError: The report is final, or the section is not
                a finding section.
            InvalidValueError: The finding no longer exists.
        """

        report = await self.editable(vault_id, report_id)
        section = await self.section(report, section_id)

        if section.kind != SectionKind.FINDING.value or section.finding_id is None:
            raise InvalidValueError('Only finding sections can be refreshed', details={'field': 'section_id'})

        finding = (await self.chosen_findings(vault_id, [section.finding_id]))[section.finding_id]
        existing = await self.sources.flows(vault_id, section.evidence_flow_ids or [])
        kept: List[int] = [flow_id for flow_id in section.evidence_flow_ids or [] if flow_id in existing]
        evidence = (await self.discover(vault_id, finding, kept))[:MAX_EVIDENCE_PER_FINDING]
        body = written(section.body)

        await ReportRevisionService(self.session, self.bus).keep(section, finding.title[:200], body)
        await self.sections.update(section, {'title': finding.title[:200], 'evidence_flow_ids': evidence, 'body': body, 'actor': current_actor()})
        await self.touched(report)
        await self.commit()
        await self.changed('section_updated', report)

        return await self.one(report, section.id)
