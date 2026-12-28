"""
API representations of reports, sections, comments and snapshots.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional

from app.core.reports.guidance import written
from app.models import Finding, Report, ReportComment, ReportSection, ReportSnapshot
from app.schemas.notes import NoteLinkRead
from app.schemas.reports import (
    Branding,
    CommentRead,
    FindingLive,
    ReportMeta,
    ReportSummary,
    SectionRead,
    SnapshotRead,
    SnapshotSummary,
)


def utcnow() -> datetime:
    """
    The current time in UTC.
    """

    return datetime.now(timezone.utc)


def report_summary(report: Report, sections: Dict[str, int], open_comments: int, snapshots: int) -> ReportSummary:
    """
    A report without its sections.

    Args:
        report: The report.
        sections: {sections, findings} counts.
        open_comments: Unresolved comments.
        snapshots: Snapshots kept.

    Returns:
        The summary.
    """

    return ReportSummary(
        id             = report.id,
        title          = report.title,
        template       = report.template,
        status         = report.status,
        audience       = report.audience,
        actor          = report.actor,
        locked         = report.status == 'final',
        branding       = Branding.model_validate(report.branding or {}),
        meta           = ReportMeta.model_validate(report.meta or {}),
        section_count  = sections.get('sections', 0),
        finding_count  = sections.get('findings', 0),
        open_comments  = open_comments,
        snapshot_count = snapshots,
        created_at     = report.created_at,
        updated_at     = report.updated_at or report.created_at,
        finalized_at   = report.finalized_at,
    )


def finding_live(finding_id: Optional[int], finding: Optional[Finding]) -> Optional[FindingLive]:
    """
    The live state of a finding section's finding.
    """

    if finding_id is None:
        return None

    if finding is None:
        return FindingLive(id=finding_id, exists=False)

    return FindingLive(
        id         = finding.id,
        exists     = True,
        title      = finding.report_text.title,
        severity   = finding.severity.value,
        status     = finding.status.value,
        confidence = finding.confidence,
        cvss_score = finding.cvss_score,
    )


def section_read(
    section:       ReportSection,
    finding:       Optional[Finding] = None,
    links:         Optional[List[NoteLinkRead]] = None,
    open_comments: int = 0,
    hint:          str = '',
) -> SectionRead:
    """
    A section with its resolved references and live finding.
    """

    return SectionRead(
        id                = section.id,
        report_id         = section.report_id,
        kind              = section.kind,
        position          = section.position,
        title             = section.title,
        body              = written(section.body),
        included          = section.included,
        hint              = hint,
        finding_id        = section.finding_id,
        note_id           = section.note_id,
        evidence_flow_ids = list(section.evidence_flow_ids or []),
        actor             = section.actor,
        finding           = finding_live(section.finding_id, finding),
        links             = links or [],
        open_comments     = open_comments,
        created_at        = section.created_at,
        updated_at        = section.updated_at or section.created_at,
    )


def comment_read(comment: ReportComment) -> CommentRead:
    """
    A reviewer comment.
    """

    return CommentRead.model_validate(comment).model_copy(update={'updated_at': comment.updated_at or comment.created_at})


def snapshot_summary(snapshot: ReportSnapshot) -> SnapshotSummary:
    """
    A snapshot without document and Markdown.
    """

    return SnapshotSummary(
        id          = snapshot.id,
        report_id   = snapshot.report_id,
        number      = snapshot.number,
        reason      = snapshot.reason,
        label       = snapshot.label,
        status      = snapshot.status,
        title       = snapshot.title,
        checksum    = snapshot.checksum,
        size        = snapshot.size,
        finding_ids = list(snapshot.finding_ids or []),
        actor       = snapshot.actor,
        created_at  = snapshot.created_at,
    )


def snapshot_read(snapshot: ReportSnapshot) -> SnapshotRead:
    """
    A snapshot with its Markdown.
    """

    return SnapshotRead(**snapshot_summary(snapshot).model_dump(), markdown=snapshot.markdown)
