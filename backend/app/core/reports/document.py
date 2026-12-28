"""
A report resolved for rendering: every section with the live data it
shows, the labels of every reference, the scope and the metadata.

The services build a `ReportDocument` from the database; the renderers
only read it. A snapshot stores `to_dict()` of the document it rendered,
so a frozen version renders again exactly, whatever happened to the
findings and requests since.
"""

import hashlib

from dataclasses import asdict, dataclass, field, replace
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class FindingData:
    """
    The fields of a finding a report shows.

    `exists` is False when the finding was deleted or never belonged to
    the workspace; every other field is then empty.
    """

    id:                 int
    exists:             bool = True
    title:              str = ''
    severity:           str = 'info'
    status:             str = 'new'
    confidence:         str = 'firm'
    cvss_score:         Optional[str] = None
    cwe_id:             Optional[str] = None
    cve_id:             Optional[str] = None
    target:             Optional[str] = None
    affected_url:       Optional[str] = None
    affected_parameter: Optional[str] = None
    description:        Optional[str] = None
    poc:                Optional[str] = None
    remediation:        Optional[str] = None
    matches:            List[Dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class EvidenceData:
    """
    One request of the HTTP history listed as evidence.

    `exists` is False when the request was deleted from history. `request`
    and `response` are the messages as text, empty when not loaded.
    """

    flow_id:     int
    exists:      bool = True
    method:      str = ''
    url:         str = ''
    status_code: Optional[int] = None
    source:      str = ''
    captured_at: Optional[str] = None
    request:     str = ''
    response:    str = ''


@dataclass(frozen=True)
class FileEvidenceData:
    """
    One workspace file attached to a finding as evidence, as it was pinned.

    `exists` is False when the file was deleted for good; what it was
    stays.
    """

    name:     str
    sha256:   str
    size:     int = 0
    revision: Optional[int] = None
    note:     Optional[str] = None
    exists:   bool = True


@dataclass(frozen=True)
class DocSection:
    """
    One section as rendered.

    Attributes:
        id: Section id, kept for validation results.
        kind: Section kind value.
        title: Heading.
        body: Markdown as written, with `[[kind:id]]` references.
        included: Rendered at all.
        finding: Live finding of a `finding` section.
        evidence: Requests listed under it.
        files: Workspace files attached to its finding as evidence.
        note_id: Embedded note, if any.
        note_title: The note's title, None when it is gone.
        note_body: The note's body.
    """

    id:         int
    kind:       str
    title:      str
    body:       str = ''
    included:   bool = True
    finding:    Optional[FindingData] = None
    evidence:   List[EvidenceData] = field(default_factory=list)
    files:      List[FileEvidenceData] = field(default_factory=list)
    note_id:    Optional[int] = None
    note_title: Optional[str] = None
    note_body:  str = ''


@dataclass(frozen=True)
class ReportDocument:
    """
    A whole report, resolved.

    Attributes:
        title: Report title.
        template: Template value.
        status: Status value.
        branding: org_name, accent_color, footer.
        meta: client, program, tester, start_date, end_date, version.
        sections: Every section in order, excluded ones too.
        labels: Current label by `kind:id`; None for a missing object.
        scope: target_domain and in / out patterns of the workspace.
        generated_at: ISO time of the resolution.
        snapshot: Snapshot number when rendered from one.
    """

    title:        str
    template:     str
    status:       str
    branding:     Dict[str, Any] = field(default_factory=dict)
    meta:         Dict[str, Any] = field(default_factory=dict)
    sections:     List[DocSection] = field(default_factory=list)
    labels:       Dict[str, Optional[str]] = field(default_factory=dict)
    scope:        Dict[str, Any] = field(default_factory=dict)
    generated_at: str = ''
    snapshot:     Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """
        Plain JSON-ready data, as a snapshot stores it.
        """

        return asdict(self)

    @property
    def findings(self) -> List[FindingData]:
        """
        Findings of the included finding sections, in report order.
        """

        return [section.finding for section in self.sections if section.included and section.finding is not None]


def section_from(data: Dict[str, Any]) -> DocSection:
    """
    A section read back from `to_dict()` data.
    """

    finding = FindingData(**data['finding']) if data.get('finding') else None
    evidence = [EvidenceData(**item) for item in data.get('evidence') or []]
    files = [FileEvidenceData(**item) for item in data.get('files') or []]

    return DocSection(**{**data, 'finding': finding, 'evidence': evidence, 'files': files})


def document_from(data: Dict[str, Any]) -> ReportDocument:
    """
    A document read back from `to_dict()` data (a snapshot).

    Args:
        data: Stored document.

    Returns:
        The document.
    """

    return ReportDocument(**{**data, 'sections': [section_from(item) for item in data.get('sections') or []]})


def without_exchanges(document: ReportDocument) -> ReportDocument:
    """
    The document with its evidence listed but not shown, for a reader who
    may read the report and not the HTTP history.
    """

    return replace(document, sections=[
        replace(section, evidence=[replace(item, request='', response='') for item in section.evidence])
        for section in document.sections
    ])


def checksum(text: str) -> str:
    """
    SHA-256 of a rendering, hex.
    """

    return hashlib.sha256(text.encode('utf-8')).hexdigest()
