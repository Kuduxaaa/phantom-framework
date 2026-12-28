"""
Validation, previews and exports of reports.

A preview renders the live report for the user's own interface and
shows what an export would hold: credentials are masked unless the
policy is `reveal`. An export is a file that leaves the workstation: it is
validated first (blocking errors refuse it with `409` unless `force`),
then rendered under the export redaction policy exactly like note and
body exports: `redact` (default) masks credentials and refuses
`reveal=true` (403), `reveal` keeps them unless `reveal=false`, `ask`
needs `reveal=true|false` on every export (409 without). An agent
exports only with the `reports.export` grant, and keeps secrets in the
file only with `sensitive.read` as well.
"""

import hashlib

from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import ConflictError
from app.core.notes.text import slug
from app.core.redaction import in_agent_call, redact_text
from app.core.redaction.policy import EXPORT_SETTING, export_decision
from app.core.reports.document import ReportDocument, checksum, document_from
from app.core.reports.html_page import render_html
from app.core.reports.kinds import RenderFormat, ReportView
from app.core.reports.markdown import RenderOptions, render_markdown
from app.core.reports.redaction import redact_document
from app.core.reports.templates import template_of
from app.core.reports.validation import Validation, validate
from app.models import Report
from app.schemas.reports import IssueRead, RenderRead, ValidationRead
from app.services.reports.resolver import ReportResolver
from app.services.setting_service import SettingService
from app.core.exceptions import InvalidValueError
from app.core.reports.docx import markdown_to_docx


if TYPE_CHECKING:
    from app.services.plugins import PluginCalls


MEDIA_TYPES = {
    RenderFormat.MARKDOWN: ('md', 'text/markdown; charset=utf-8'),
    RenderFormat.HTML:     ('html', 'text/html; charset=utf-8'),
    RenderFormat.DOCX:     ('docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'),
}


@dataclass(frozen=True)
class ReportExport:
    """
    A finished export.

    Attributes:
        filename: Download file name.
        media_type: Content type.
        data: Bytes to serve.
        redacted: Credentials were masked.
        checksum: SHA-256 of the text served.
    """

    filename:   str
    media_type: str
    data:       bytes
    redacted:   bool
    checksum:   str


@dataclass(frozen=True)
class PluginFormat:
    """
    A report format contributed by a plugin (`docs/plugins/contracts.md`).
    """

    calls:     'PluginCalls'
    plugin_id: str
    format_id: str


def render(document: ReportDocument, format: RenderFormat, view: ReportView, raw: bool = False) -> str:
    """
    A document in one format and view.
    """

    options = RenderOptions(view=view, raw=raw)

    return render_markdown(document, options) if format == RenderFormat.MARKDOWN else render_html(document, options)


def validation_read(result: Validation) -> ValidationRead:
    """
    The API form of a validation.
    """

    return ValidationRead(
        ok       = result.ok,
        errors   = [IssueRead.model_validate(issue, from_attributes=True) for issue in result.errors],
        warnings = [IssueRead.model_validate(issue, from_attributes=True) for issue in result.warnings],
    )


class ReportRenderService(ReportResolver):
    """
    Validate, preview and export reports.
    """

    async def export_mode(self) -> str:
        """
        The export redaction policy mode.
        """

        return (await SettingService(self.session, self.bus).redaction()).export.mode

    async def check(self, report: Report, document: Optional[ReportDocument] = None) -> Validation:
        """
        Validate a report against its template, as resolved now.
        """

        resolved = document or await self.document(report)
        open_comments = len(await self.comments.of_report(report.id, resolved=False))

        return validate(resolved, template_of(report.template), open_comments, await self.export_mode() == 'reveal')

    async def validate(self, report_id: int) -> ValidationRead:
        """
        Errors and warnings of a report.

        Raises:
            NotFoundError: The report is not in the workspace.
        """

        return validation_read(await self.check(await self.owned(report_id)))

    async def preview(self, report_id: int, format: RenderFormat, view: Optional[ReportView]) -> RenderRead:
        """
        The live report rendered for the interface, in its default view
        unless one is given. Credentials are masked as in the export,
        unless the export policy keeps them.

        Raises:
            NotFoundError: The report is not in the workspace.
            InvalidValueError: DOCX was asked for; it is a download only.
        """

        if format == RenderFormat.DOCX:
            raise InvalidValueError('DOCX is a download; preview the report as Markdown or HTML', details={'field': 'format'})

        report = await self.owned(report_id)
        chosen = view or ReportView(report.audience)
        document = self.readable(await self.document(report))
        masked = await self.export_mode() != 'reveal'
        content = render(redact_document(document) if masked else document, format, chosen)
        content = redact_text(content) if masked and format == RenderFormat.MARKDOWN else content

        return RenderRead(format=format, view=chosen, content=content, checksum=checksum(content), size=len(content.encode('utf-8')))

    async def redacts(self, reveal: Optional[bool]) -> bool:
        """
        Whether this export masks credentials, from the export policy.

        An agent needs `reports.export` on the workspace, and `sensitive.read`
        too for an export that keeps the secrets.

        Raises:
            PermissionDeniedError: An agent without those grants, or
                `reveal=true` while the policy always redacts.
            ConflictError: The policy asks and no choice was given.
        """

        require(Resource.REPORTS, Action.EXPORT)

        decision = export_decision(await self.export_mode(), reveal)

        if decision == 'reveal' and in_agent_call():
            require(Resource.SENSITIVE, Action.READ)

        if decision == 'ask':
            raise ConflictError(
                'Choose whether this export includes secrets',
                details = {'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'},
            )

        return decision == 'redact'

    @staticmethod
    def finish(document: ReportDocument, format: RenderFormat, view: ReportView, redact: bool, stem: str) -> ReportExport:
        """
        Render a document already prepared under the export policy.
        """

        source = RenderFormat.MARKDOWN if format == RenderFormat.DOCX else format
        text = render(document, source, view)
        text = redact_text(text) if redact and source == RenderFormat.MARKDOWN else text
        extension, media_type = MEDIA_TYPES[format]
        suffix = '-executive' if view == ReportView.EXECUTIVE else ''

        if format == RenderFormat.DOCX:
            data = markdown_to_docx(text, stem)

            return ReportExport(f'{slug(stem, "report")}{suffix}.{extension}', media_type, data, redact, hashlib.sha256(data).hexdigest())

        return ReportExport(f'{slug(stem, "report")}{suffix}.{extension}', media_type, text.encode('utf-8'), redact, checksum(text))

    async def deliver(
        self,
        document:        ReportDocument,
        format:          RenderFormat,
        view:            ReportView,
        redact:          bool,
        stem:            str,
        plugin:          Optional[PluginFormat] = None,
        *,
        snapshot_number: Optional[int]          = None,
    ) -> ReportExport:
        """
        Render an export, with a plugin format when one is chosen. The
        plugin gets the document already masked when the policy masks, so
        it never sees what a built-in download would not contain.
        """

        shown = redact_document(document) if redact else document
        title = redact_text(stem) if redact else stem
        if snapshot_number is not None:
            title = f'{title}-v{snapshot_number}'

        if plugin is None:
            return self.finish(shown, format, view, redact, title)

        data, extension, media_type = await plugin.calls.report(plugin.plugin_id, plugin.format_id, shown.to_dict(), view.value, redact)
        suffix = '-executive' if view == ReportView.EXECUTIVE else ''

        return ReportExport(f'{slug(title, "report")}{suffix}.{extension}', media_type, data, redact, hashlib.sha256(data).hexdigest())

    async def export(
        self,
        report_id: int,
        format:    RenderFormat,
        view:      Optional[ReportView],
        reveal:    Optional[bool],
        force:     bool = False,
        plugin:    Optional[PluginFormat] = None,
    ) -> ReportExport:
        """
        The live report as a file, validated first.

        Raises:
            NotFoundError: The report is not in the workspace.
            ConflictError: Blocking validation errors without `force`,
                or the `ask` policy without a choice.
            PermissionDeniedError: An agent without the export grants, or
                reveal refused.
        """

        report = await self.owned(report_id)
        redact = await self.redacts(reveal)
        document = await self.document(report)
        result = await self.check(report, document)

        if not result.ok and not force:
            raise ConflictError(
                'The report has blocking problems; fix them or export with force=true',
                details = {'errors': [issue.model_dump(mode='json') for issue in validation_read(result).errors], 'confirm': 'force=true'},
            )

        return await self.deliver(self.readable(document), format, view or ReportView(report.audience), redact, report.title, plugin)

    async def export_snapshot(
        self,
        report_id:   int,
        snapshot_id: int,
        format:      RenderFormat,
        view:        Optional[ReportView],
        reveal:      Optional[bool],
        plugin:      Optional[PluginFormat] = None,
    ) -> ReportExport:
        """
        A frozen version as a file, rendered from the stored document
        under the export policy.

        Raises:
            NotFoundError: The report or snapshot is not found.
            ConflictError: The `ask` policy without a choice.
            PermissionDeniedError: An agent without the export grants, or
                reveal refused.
        """

        report = await self.owned(report_id)
        snapshot = await self.snapshot(report, snapshot_id)

        redact = await self.redacts(reveal)
        document = self.readable(document_from(snapshot.document))

        return await self.deliver(
            document, format, view or ReportView(report.audience), redact, snapshot.title, plugin, snapshot_number=snapshot.number,
        )
