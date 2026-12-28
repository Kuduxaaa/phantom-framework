"""
Report section schemas.
"""

from datetime import datetime
from typing import Annotated, List, Optional

from pydantic import Field

from app.core.reports.kinds import SectionKind
from app.core.reports.limits import MAX_SECTIONS_PER_REPORT
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.notes import NoteLinkRead
from app.schemas.reports.fields import EvidenceIds, ReportTitle, SectionBody, UniqueIds


class SectionCreate(Schema):
    """
    A new section. A `finding` section needs `finding_id`, and its title
    defaults to the finding's; `position` inserts it there (default: at
    the end).
    """

    kind:              SectionKind
    title:             Optional[ReportTitle] = None
    body:              SectionBody = ''
    included:          bool = True
    finding_id:        Optional[int] = None
    note_id:           Optional[int] = None
    evidence_flow_ids: EvidenceIds = Field(default_factory=list)
    position:          Optional[int] = Field(default=None, ge=0)


class SectionUpdate(Schema):
    """
    Changes to a section; omitted fields are unchanged. `note_id: null`
    removes the embedded note; `evidence_flow_ids` replaces the list.
    `base_updated_at` is the version the edit started from: a title or
    body change over a newer version is refused with 409 `stale` (the
    database clock counts whole seconds on SQLite, so two saves within
    one second are not told apart). `resolve_conflict` saves over it on
    purpose and always keeps the replaced text as a revision.
    """

    title:             Optional[ReportTitle] = None
    body:              Optional[SectionBody] = None
    included:          Optional[bool] = None
    note_id:           Optional[int] = None
    evidence_flow_ids: Optional[EvidenceIds] = None
    base_updated_at:   Optional[datetime] = None
    resolve_conflict:  bool = False


class SectionOrder(Schema):
    """
    Every section id of the report, in the new order.
    """

    section_ids: Annotated[UniqueIds, Field(min_length=1, max_length=MAX_SECTIONS_PER_REPORT)]


class FindingLive(ReadSchema):
    """
    What a finding section shows of its finding right now; `exists` is
    false once the finding is deleted.
    """

    id:         int
    exists:     bool
    title:      str = ''
    severity:   str = 'info'
    status:     str = 'new'
    confidence: str = 'firm'
    cvss_score: Optional[str] = None


class SectionRead(ReadSchema):
    """
    A section with its references resolved and, for a finding section,
    the live state of its finding.
    """

    id:                int
    report_id:         int
    kind:              SectionKind
    position:          int
    title:             str
    body:              str
    included:          bool
    hint:              str = ''
    finding_id:        Optional[int] = None
    note_id:           Optional[int] = None
    evidence_flow_ids: List[int] = Field(default_factory=list)
    actor:             str
    finding:           Optional[FindingLive] = None
    links:             List[NoteLinkRead] = Field(default_factory=list)
    open_comments:     int = 0
    created_at:        Optional[UTCDateTime] = None
    updated_at:        Optional[UTCDateTime] = None
