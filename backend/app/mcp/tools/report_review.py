"""
Report review tools: move a report through review (draft, in review,
final, reopened) and export it as a file.

Both are grant-checked like any other capability (`reports.update` and
`reports.export`), not reserved to the user: finalising validates the
report and freezes it in a snapshot, exactly as in the interface. An
export follows the export redaction policy, and an export that keeps
secrets also needs `sensitive.read`; the result then goes through the
MCP redaction policy like every other tool result.
"""

from typing import Annotated, Any, Dict, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.reports.kinds import ReportStatus
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.report_params import Format, ReportId, View
from app.schemas.reports import StatusChange


Force = Annotated[bool, Field(description='Go ahead despite blocking validation errors (see report_validate). Default false.')]


def register(toolkit: Toolkit) -> None:
    """
    Register the report review tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('report_status', requires=(Resource.REPORTS, Action.UPDATE), idempotent=True)
    async def report_status(
        report_id: ReportId,
        status:    Annotated[ReportStatus, Field(description='draft, in_review or final; draft reopens a final report.')],
        force:     Force = False,
    ) -> Dict[str, Any]:
        """
        Move a report through review. Final validates the report, freezes it in a snapshot and locks it; draft reopens it.

        Returns:
            The report with its new status, locked flag and sections, redacted.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            report = await services.reports.review.move(report_id, StatusChange(status=status, force=force))

        return {**disclosure.reports(report), **disclosure.marker}

    @toolkit.tool('report_export', requires=(Resource.REPORTS, Action.EXPORT), read_only=True)
    async def report_export(
        report_id:      ReportId,
        format:         Format,
        view:           View = None,
        keep_secrets:   Annotated[Optional[bool], Field(description='Keep credentials in the file (needs sensitive.read and an export policy that allows it); default: the export policy.')] = None,
        force:          Force = False,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Export the live report as a file (Markdown, or HTML as a standalone page), validated first.

        Returns:
            {filename, media_type, checksum, redacted_in_file, content, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            export = await services.reports.renders.export(report_id, format, view, keep_secrets, force)

        record = {
            'filename':         export.filename,
            'media_type':       export.media_type,
            'checksum':         export.checksum,
            'redacted_in_file': export.redacted,
            'content':          export.data.decode('utf-8', errors='replace'),
        }

        return {**disclosure.reports(record), **disclosure.marker}
