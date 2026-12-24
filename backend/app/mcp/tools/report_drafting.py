"""
Report drafting tools: add and change sections, read a section's earlier
versions, comment as a reviewer, validate and render a preview.

Text that still carries a redaction placeholder is refused on write, as
for notes: copied back from a redacted read it would replace the user's
credentials. Renderings go through the MCP redaction policy; they are
previews, never exports.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.reports.kinds import RenderFormat, SectionKind
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.note_params import refuse_masked_text
from app.mcp.tools.payload_params import optional
from app.mcp.tools.report_params import AppendText, CommentText, Format, ReportId, SectionId, SectionText, TitleText, View
from app.schemas.reports import CommentCreate, SectionCreate, SectionUpdate


EvidenceIds = Annotated[Optional[List[int]], Field(max_length=20, description='Requests of HTTP history listed as evidence (from flow_list); replaces the list.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the report drafting tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('report_section_add', requires=(Resource.REPORTS, Action.CREATE))
    async def report_section_add(
        report_id:         ReportId,
        kind:              Annotated[SectionKind, Field(description='summary, scope, methodology, findings, finding, evidence, impact, limitations, remediation, appendix, retest or custom.')],
        title:             Optional[TitleText] = None,
        body:              Optional[SectionText] = None,
        finding_id:        Annotated[Optional[int], Field(description='Finding a finding section shows (required for kind finding).')] = None,
        note_id:           Annotated[Optional[int], Field(description='Note embedded by reference.')] = None,
        evidence_flow_ids: EvidenceIds = None,
        position:          Annotated[Optional[int], Field(ge=0, description='Insert at this position; default: the end.')] = None,
    ) -> Dict[str, Any]:
        """
        Add a section to a draft report. Refused on a final report. Recorded with actor "agent".

        Returns:
            The section with its resolved links and live finding.
        """

        refuse_masked_text(title=title, body=body)

        disclosure = await toolkit.disclosure()
        payload = SectionCreate.model_validate(optional(
            kind              = kind,
            title             = title,
            body              = body,
            finding_id        = finding_id,
            note_id           = note_id,
            evidence_flow_ids = evidence_flow_ids,
            position          = position,
        ))

        async with toolkit.services() as services:
            section = await services.reports.sections.add(report_id, payload)

        return {**disclosure.reports(section), **disclosure.marker}

    @toolkit.tool('report_section_update', requires=(Resource.REPORTS, Action.UPDATE))
    async def report_section_update(
        report_id:         ReportId,
        section_id:        SectionId,
        title:             Optional[TitleText] = None,
        body:              Optional[SectionText] = None,
        append:            Optional[AppendText] = None,
        included:          Annotated[Optional[bool], Field(description='Include (true) or exclude (false) the section; omit to keep.')] = None,
        evidence_flow_ids: EvidenceIds = None,
    ) -> Dict[str, Any]:
        """
        Change a section of a draft report; omitted arguments keep their value. Use append to add to a body you read redacted. Recorded with actor "agent".

        Returns:
            The section as report_section_add returns it.
        """

        refuse_masked_text(title=title, body=body, append=append)

        disclosure = await toolkit.disclosure()
        payload = SectionUpdate.model_validate(optional(title=title, body=body, included=included, evidence_flow_ids=evidence_flow_ids))

        async with toolkit.services() as services:
            section = await services.reports.sections.change(report_id, section_id, payload, append)

        return {**disclosure.reports(section), **disclosure.marker}

    @toolkit.tool('report_comment_add', requires=(Resource.REPORTS, Action.CREATE))
    async def report_comment_add(
        report_id:  ReportId,
        body:       CommentText,
        section_id: Annotated[Optional[int], Field(description='Section the comment is about; omit for the whole report.')] = None,
    ) -> Dict[str, Any]:
        """
        Leave a reviewer comment on a report or one of its sections (author "agent"); the user resolves it.

        Returns:
            {id, report_id, section_id, author, body, resolved, created_at, redacted}.
        """

        refuse_masked_text(body=body)

        disclosure = await toolkit.disclosure()
        payload = CommentCreate.model_validate(optional(body=body, section_id=section_id))

        async with toolkit.services() as services:
            comment = await services.reports.review.comment_add(report_id, payload)

        return {**disclosure.reports(comment), **disclosure.marker}

    @toolkit.tool('report_section_revisions', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_section_revisions(report_id: ReportId, section_id: SectionId) -> Dict[str, Any]:
        """
        Earlier versions of a report section, newest first: the title and body it had, who wrote that version and when it was replaced. Restoring one is a user action.

        Returns:
            {revisions: [{id, title, body, actor, written_at, created_at}], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            rows = await services.reports.revisions.list(report_id, section_id)

        return {**disclosure.reports({'revisions': [row.model_dump(mode='json') for row in rows]}), **disclosure.marker}

    @toolkit.tool('report_validate', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_validate(report_id: ReportId) -> Dict[str, Any]:
        """
        Check a report before the user exports it: required sections, metadata, findings and their status, broken references and evidence, credentials in the text, open comments.

        Returns:
            {ok, errors: [{level, code, message, section_id, details}], warnings: [...], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            result = await services.reports.renders.validate(report_id)

        return {**disclosure.reports(result), **disclosure.marker}

    @toolkit.tool('report_render', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_render(
        report_id:      ReportId,
        format:         Format = RenderFormat.MARKDOWN,
        view:           View = None,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Preview a report rendered as Markdown or HTML in the technical or executive view. A preview only: exports are the user's.

        Returns:
            {format, view, content, checksum, size, redacted}; checksum is of the unredacted rendering.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            rendered = await services.reports.renders.preview(report_id, format, view)

        return {**disclosure.reports(rendered), **disclosure.marker}
