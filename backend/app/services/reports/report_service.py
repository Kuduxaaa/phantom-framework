"""
Report use cases: templates, list, read, create from a template and
chosen findings, change details and branding, delete.
"""

from typing import Any, Dict, List

from app.core.exceptions import InvalidValueError
from app.core.reports.limits import MAX_REPORTS_PER_VAULT
from app.core.reports.templates import TEMPLATES
from app.models import Report
from app.repositories import FileAttachmentRepository
from app.schemas.reports import ReportCreate, ReportRead, ReportSummary, ReportUpdate, SectionSpecRead, TemplateRead
from app.services.reports.access import DELETED_EVENT, current_actor
from app.services.reports.builder import ReportBuilder
from app.services.reports.views import utcnow
from app.services.vault_service import VaultService


def merged(current: Dict[str, Any], changes: Dict[str, Any]) -> Dict[str, Any]:
    """
    A JSON detail map with the sent keys replaced; None removes a key.
    """

    result = dict(current or {})

    for key, value in changes.items():
        if value is None:
            result.pop(key, None)

        else:
            result[key] = value

    return result


class ReportService(ReportBuilder):
    """
    Reports of a vault.
    """

    @staticmethod
    def templates() -> List[TemplateRead]:
        """
        The built-in templates with their sections.
        """

        return [
            TemplateRead(
                name          = spec.name,
                title         = spec.title,
                description   = spec.description,
                audience      = spec.audience,
                required_meta = list(spec.required_meta),
                finding_hint  = spec.finding_hint,
                sections      = [
                    SectionSpecRead(kind=item.kind.value, title=item.title, required=item.required, included=item.included, body=item.body, hint=item.hint)
                    for item in spec.sections
                ],
            )
            for spec in TEMPLATES.values()
        ]

    async def list(self, vault_id: int) -> List[ReportSummary]:
        """
        A vault's reports without sections, most recently changed first.

        Raises:
            NotFoundError: The vault does not exist.
        """

        await self.vault(vault_id)

        return await self.summaries(await self.reports.of_vault(vault_id))

    async def read(self, report: Report) -> ReportRead:
        """
        A report with its sections resolved.
        """

        summary = (await self.summaries([report]))[0]
        sections = await self.section_reads(report, await self.sections.of_report(report.id))

        return ReportRead(**summary.model_dump(), sections=sections)

    async def get(self, vault_id: int, report_id: int) -> ReportRead:
        """
        One report of a vault with its sections.

        Raises:
            NotFoundError: The report is not in the vault.
        """

        return await self.read(await self.owned(vault_id, report_id))

    async def create(self, vault_id: int, payload: ReportCreate) -> ReportRead:
        """
        Create a report from a template and the chosen findings and notes.
        Announces `report.updated` (created).

        Raises:
            NotFoundError: The vault does not exist.
            InvalidValueError: A chosen object is not in the vault, or the
                vault holds 500 reports.
        """

        vault = await VaultService(self.session, self.bus).get(vault_id)

        if await self.reports.count_in(vault_id) >= MAX_REPORTS_PER_VAULT:
            raise InvalidValueError(f'A workspace holds at most {MAX_REPORTS_PER_VAULT} reports', details={'limit': MAX_REPORTS_PER_VAULT})

        spec = TEMPLATES[payload.template]
        now = utcnow()
        meta = payload.meta.model_dump(mode='json', exclude_none=True)
        meta.setdefault('version', '1.0')

        report = await self.reports.create({
            'vault_id':   vault_id,
            'title':      payload.title or spec.title,
            'template':   spec.name.value,
            'status':     'draft',
            'audience':   (payload.audience or spec.audience).value,
            'branding':   payload.branding.model_dump(mode='json', exclude_none=True),
            'meta':       meta,
            'actor':      current_actor(),
            'created_at': now,
            'updated_at': now,
        })

        await self.lay_out(report, vault, spec, payload)
        await self.commit()
        await self.changed('created', report)

        return await self.read(report)

    async def update(self, vault_id: int, report_id: int, payload: ReportUpdate) -> ReportRead:
        """
        Change title, default view, branding or details. Announces
        `report.updated` (updated).

        Raises:
            NotFoundError: The report is not in the vault.
            InvalidStateError: The report is final.
        """

        report = await self.editable(vault_id, report_id)
        changes: Dict[str, Any] = {'actor': current_actor(), 'updated_at': utcnow()}

        if payload.title is not None:
            changes['title'] = payload.title

        if payload.audience is not None:
            changes['audience'] = payload.audience.value

        if payload.branding is not None:
            changes['branding'] = merged(report.branding, payload.branding.model_dump(mode='json', exclude_unset=True))

        if payload.meta is not None:
            changes['meta'] = merged(report.meta, payload.meta.model_dump(mode='json', exclude_unset=True))

        await self.reports.update(report, changes)
        await self.commit()
        await self.changed('updated', report)

        return await self.read(report)

    async def delete(self, vault_id: int, report_id: int) -> None:
        """
        Delete a report with its sections, snapshots, comments and file
        attachments.
        Announces `report.deleted`.

        Raises:
            NotFoundError: The report is not in the vault.
        """

        report = await self.owned(vault_id, report_id)

        await FileAttachmentRepository(self.session).drop_objects(vault_id, 'report', [report.id])
        await self.reports.delete(report)
        await self.commit()
        await self.announce(DELETED_EVENT, {'id': report_id, 'vault_id': vault_id}, vault_id=vault_id)
