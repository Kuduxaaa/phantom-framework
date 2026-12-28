"""
A report resolved now: its sections with the live data of every finding,
evidence request, evidence file and embedded note, and the current label
of every `[[kind:id]]` reference.

Nothing a report shows is copied into it. Each read asks the database,
one query per kind of object, so a fix to a finding or the deletion of a
request shows in the next rendering; a snapshot stores the resolved
document to freeze it.
"""

from typing import Dict, List, Optional, Sequence

from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.core.notes.links import distinct_links
from app.core.reports.document import DocSection, EvidenceData, FileEvidenceData, FindingData, ReportDocument, document_from, without_exchanges
from app.core.reports.guidance import written
from app.core.reports.kinds import ReportStatus, SectionKind
from app.core.reports.limits import MAX_REFERENCES_PER_REPORT
from app.core.reports.references import collect, label_key
from app.core.reports.templates import template_of
from app.models import FileAttachment, Finding, ProxyFlow, Report, ReportSection
from app.repositories.file_attachment import FileAttachmentRepository
from app.schemas.reports import SectionRead
from app.services.notes.link_service import NoteLinkService
from app.services.notes.views import as_utc
from app.services.reports.access import ReportAccess
from app.services.reports.exchanges import exchange_text
from app.services.reports.views import section_read, utcnow
from app.services.workspace_service import WorkspaceService


MAX_MATCHES = 20


def evidence_of(flow_id: int, flow: Optional[ProxyFlow]) -> EvidenceData:
    """
    One evidence request with its messages, or a missing marker.
    """

    if flow is None:
        return EvidenceData(flow_id=flow_id, exists=False)

    source = getattr(flow.source, 'value', flow.source) or 'proxy'
    captured = as_utc(flow.created_at).isoformat(timespec='seconds') if flow.created_at else None
    request, response = exchange_text(flow)

    return EvidenceData(
        flow_id     = flow_id,
        method      = flow.method,
        url         = flow.url,
        status_code = flow.status_code,
        source      = str(source),
        captured_at = captured,
        request     = request,
        response    = response,
    )


def file_evidence(item: FileAttachment) -> FileEvidenceData:
    """
    One evidence file as it was pinned; the file's current state is not
    read, so the report shows what was evidence.
    """

    return FileEvidenceData(
        name     = item.name,
        sha256   = item.sha256,
        size     = item.size,
        revision = item.revision,
        note     = item.note,
        exists   = item.file_id is not None,
    )


def finding_data(finding_id: int, finding: Optional[Finding]) -> FindingData:
    """
    The fields of a finding a report shows, or a missing marker.
    """

    if finding is None:
        return FindingData(id=finding_id, exists=False)

    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    matches = [
        {
            'method':      item.get('method'),
            'url':         item.get('url'),
            'status_code': item.get('status_code'),
            'payload':     item.get('payload'),
            'excerpt':     item.get('reflection'),
        }
        for item in (evidence.get('matches') or [])[:MAX_MATCHES]
        if isinstance(item, dict)
    ]

    text = finding.report_text
    return FindingData(
        id                 = finding.id,
        title              = text.title,
        severity           = finding.severity.value,
        status             = finding.status.value,
        confidence         = finding.confidence,
        cvss_score         = finding.cvss_score,
        cwe_id             = finding.cwe_id,
        cve_id             = finding.cve_id,
        target             = finding.target.identifier if finding.target is not None else None,
        affected_url       = finding.affected_url,
        affected_parameter = finding.affected_parameter,
        description        = text.description,
        poc                = finding.poc,
        remediation        = text.remediation,
        matches            = matches,
    )


class ReportResolver(ReportAccess):
    """
    Resolve reports for reading, rendering and validation.
    """

    async def labels(self, bodies: Sequence[str]) -> Dict[str, Optional[str]]:
        """
        Current labels of everything the texts reference, by `kind:id`.
        """

        pairs = collect(bodies)[:MAX_REFERENCES_PER_REPORT]
        found = await NoteLinkService(self.session, self.bus).labels(pairs) if pairs else {}

        return {label_key(kind, object_id): label for (kind, object_id), label in found.items()}

    async def document(self, report: Report, sections: Optional[List[ReportSection]] = None, live: bool = False) -> ReportDocument:
        """
        The report resolved now, or, for a final report, the version frozen
        when it was finalised, so a locked report never changes under later
        edits to its findings and never contradicts itself. `live` resolves
        it from current data even when final (used to take the snapshot).

        Args:
            report: The report.
            sections: Its sections, when already loaded.
            live: Resolve from current data even for a final report.

        Returns:
            The document every renderer reads.
        """

        if not live and report.status == ReportStatus.FINAL.value:
            frozen = await self.snapshots.final_for(report.id)

            if frozen is not None:
                return document_from(frozen.document)

        rows = sections if sections is not None else await self.sections.of_report(report.id)
        workspace = await WorkspaceService(self.session, self.bus).get()

        findings = await self.sources.findings([row.finding_id for row in rows if row.finding_id is not None])
        flows = await self.sources.exchanges([flow_id for row in rows for flow_id in row.evidence_flow_ids or []])
        notes = await self.sources.notes([row.note_id for row in rows if row.note_id is not None])
        attached = await FileAttachmentRepository(self.session).of_objects('finding', list(findings))

        resolved = []

        for row in rows:
            note = notes.get(row.note_id) if row.note_id is not None else None

            resolved.append(DocSection(
                id         = row.id,
                kind       = row.kind,
                title      = row.title,
                body       = written(row.body),
                included   = row.included,
                finding    = finding_data(row.finding_id, findings.get(row.finding_id)) if row.finding_id is not None else None,
                evidence   = [evidence_of(flow_id, flows.get(flow_id)) for flow_id in row.evidence_flow_ids or []],
                files      = [file_evidence(item) for item in attached.get(row.finding_id, [])] if row.finding_id is not None else [],
                note_id    = row.note_id,
                note_title = note[0] if note else None,
                note_body  = note[1] if note else '',
            ))

        texts = [text for section in resolved for text in (section.body, section.note_body)]
        texts += [text or '' for section in resolved if section.finding for text in (section.finding.description, section.finding.poc, section.finding.remediation)]

        return ReportDocument(
            title        = report.title,
            template     = report.template,
            status       = report.status,
            branding     = dict(report.branding or {}),
            meta         = dict(report.meta or {}),
            sections     = resolved,
            labels       = await self.labels(texts),
            scope        = {'target_domain': workspace.target_domain, **(workspace.scope_rules or {} if workspace.scope_enabled else {})},
            generated_at = utcnow().isoformat(timespec='seconds'),
        )

    @staticmethod
    def readable(document: ReportDocument) -> ReportDocument:
        """
        The document as the caller may see it: an agent without
        `http_evidence.read` gets the evidence listed, not shown.
        """

        principal = current_principal()
        allowed = principal is None or principal.allows(Resource.HTTP_EVIDENCE, Action.READ)

        return document if allowed else without_exchanges(document)

    async def section_reads(self, report: Report, rows: List[ReportSection]) -> List[SectionRead]:
        """
        Sections with references resolved, live findings and open
        comment counts, a few queries for all of them.
        """

        findings = await self.sources.findings([row.finding_id for row in rows if row.finding_id is not None])
        labels = await self.labels([row.body for row in rows])
        comments = await self.comments.of_report(report.id, resolved=False)
        open_by_section: Dict[int, int] = {}

        for comment in comments:
            if comment.section_id is not None:
                open_by_section[comment.section_id] = open_by_section.get(comment.section_id, 0) + 1

        spec = template_of(report.template)
        reads = []

        for row in rows:
            links = [
                NoteLinkService.link(kind, object_id, labels.get(label_key(kind, object_id)))
                for kind, object_id in distinct_links(row.body)
            ]
            finding = findings.get(row.finding_id) if row.finding_id is not None else None

            reads.append(section_read(row, finding, links, open_by_section.get(row.id, 0), spec.hint(SectionKind(row.kind))))

        return reads
