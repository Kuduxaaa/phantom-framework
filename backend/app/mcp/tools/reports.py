"""
Report tools: templates, list, read and create reports from a template
and explicitly chosen findings.

Agents may draft reports, write sections and comment (see
`report_drafting`), always recorded with actor "agent", and with the
grants finalise, reopen and export them (`report_review`). Snapshots,
deleting and reordering have no tool. Every result goes through the MCP
redaction policy.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.reports.kinds import ReportTemplate, ReportView
from app.core.reports.limits import MAX_FINDINGS_PER_REPORT, MAX_NOTES_PER_REPORT
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.note_params import refuse_masked_text
from app.mcp.tools.payload_params import optional
from app.mcp.tools.report_params import ReportId, TitleText
from app.schemas.reports import EvidenceChoice, ReportCreate


def register(toolkit: Toolkit) -> None:
    """
    Register the report tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('report_templates', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_templates() -> Dict[str, Any]:
        """
        The built-in report templates (bug_bounty, pentest, executive, custom) with their sections, required ones and starter text.

        Returns:
            {templates: [{name, title, description, audience, required_meta, sections: [{kind, title, required, included, body}]}]}.
        """

        async with toolkit.services() as services:
            await services.reports.reports.workspace()

        return {'templates': [item.model_dump(mode='json') for item in services.reports.reports.templates()]}

    @toolkit.tool('report_list', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_list() -> Dict[str, Any]:
        """
        The workspace's reports without sections, most recently changed first.

        Returns:
            {items: [{id, title, template, status, audience, locked, meta, section_count, finding_count, open_comments, ...}], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            items = await services.reports.reports.list()

        return {'items': disclosure.reports(items), **disclosure.marker}

    @toolkit.tool('report_get', requires=(Resource.REPORTS, Action.READ), read_only=True)
    async def report_get(report_id: ReportId, reveal_secrets: RevealSecrets = None) -> Dict[str, Any]:
        """
        One report with its sections in order: Markdown bodies, resolved [[references]], and each finding section's live finding.

        Returns:
            The report with `sections` and `redacted`.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            report = await services.reports.reports.get(report_id)

        return {**disclosure.reports(report), **disclosure.marker}

    @toolkit.tool('report_create', requires=(Resource.REPORTS, Action.CREATE))
    async def report_create(
        template:      Annotated[ReportTemplate, Field(description='bug_bounty, pentest, executive or custom; see report_templates.')],
        finding_ids:   Annotated[List[int], Field(max_length=MAX_FINDINGS_PER_REPORT, description='Findings to report, one section each (from finding_list).')],
        title:         Optional[TitleText] = None,
        note_ids:      Annotated[Optional[List[int]], Field(max_length=MAX_NOTES_PER_REPORT, description='Notes embedded by reference (from note_list).')] = None,
        evidence:      Annotated[Optional[List[EvidenceChoice]], Field(description='Requests chosen as evidence: [{finding_id, flow_ids}].')] = None,
        auto_evidence: Annotated[bool, Field(description='Also list requests the finding text or notes about it reference.')] = True,
        audience:      Annotated[Optional[ReportView], Field(description='Default view: technical or executive.')] = None,
    ) -> Dict[str, Any]:
        """
        Draft a report from a template and explicitly chosen findings and notes. Recorded with actor "agent"; the user reviews, finalises and exports it.

        Returns:
            The report as report_get returns it.
        """

        refuse_masked_text(title=title)

        disclosure = await toolkit.disclosure()
        payload = ReportCreate.model_validate(optional(
            title         = title,
            template      = template,
            finding_ids   = finding_ids,
            note_ids      = note_ids,
            evidence      = [item.model_dump() for item in evidence] if evidence else None,
            auto_evidence = auto_evidence,
            audience      = audience,
        ))

        async with toolkit.services() as services:
            report = await services.reports.reports.create(payload)

        return {**disclosure.reports(report), **disclosure.marker}
