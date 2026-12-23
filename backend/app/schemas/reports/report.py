"""
Report schemas: creating from a template, changing, reading, status.
"""

from typing import Annotated, List, Optional

from pydantic import Field, StringConstraints

from app.core.reports.kinds import ReportStatus, ReportTemplate, ReportView
from app.core.reports.limits import MAX_FINDINGS_PER_REPORT, MAX_NOTES_PER_REPORT
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.reports.fields import Branding, EvidenceIds, ReportMeta, ReportTitle, UniqueIds
from app.schemas.reports.section import SectionRead


class EvidenceChoice(Schema):
    """
    Requests of HTTP history chosen as evidence of one finding.
    """

    finding_id: int
    flow_ids:   EvidenceIds


class ReportCreate(Schema):
    """
    A new report built from a template and explicitly chosen findings.

    Each finding gets a section, most severe first. `evidence` names the
    requests of each finding; with `auto_evidence` the requests that
    notes about the finding (or its own text) reference are added too.
    Each of `note_ids` is embedded as a section by reference.
    """

    title:         Optional[ReportTitle] = None
    template:      ReportTemplate = ReportTemplate.CUSTOM
    audience:      Optional[ReportView] = None
    finding_ids:   Annotated[UniqueIds, Field(max_length=MAX_FINDINGS_PER_REPORT)] = Field(default_factory=list)
    note_ids:      Annotated[UniqueIds, Field(max_length=MAX_NOTES_PER_REPORT)] = Field(default_factory=list)
    evidence:      Annotated[List[EvidenceChoice], Field(max_length=MAX_FINDINGS_PER_REPORT)] = Field(default_factory=list)
    auto_evidence: bool = True
    branding:      Branding = Field(default_factory=Branding)
    meta:          ReportMeta = Field(default_factory=ReportMeta)


class ReportUpdate(Schema):
    """
    Changes to a report; omitted fields are unchanged. `branding` and
    `meta` change only the keys sent (`null` clears one).
    """

    title:    Optional[ReportTitle] = None
    audience: Optional[ReportView] = None
    branding: Optional[Branding] = None
    meta:     Optional[ReportMeta] = None


class StatusChange(Schema):
    """
    A move through review: draft → in_review → final, back to draft from
    either. `force` finalises despite validation errors; `note` is the
    reviewer's remark, kept in the approval history.
    """

    status: ReportStatus
    force:  bool = False
    note:   Optional[Annotated[str, StringConstraints(max_length=2000)]] = None


class ReportSummary(ReadSchema):
    """
    A report without its sections: what lists show and events carry.
    """

    id:             int
    vault_id:       int
    title:          str
    template:       ReportTemplate
    status:         ReportStatus
    audience:       ReportView
    actor:          str
    locked:         bool
    branding:       Branding
    meta:           ReportMeta
    section_count:  int = 0
    finding_count:  int = 0
    open_comments:  int = 0
    snapshot_count: int = 0
    created_at:     Optional[UTCDateTime] = None
    updated_at:     Optional[UTCDateTime] = None
    finalized_at:   Optional[UTCDateTime] = None


class ReportRead(ReportSummary):
    """
    A report with its sections in order.
    """

    sections: List[SectionRead] = Field(default_factory=list)


class SectionSpecRead(ReadSchema):
    """
    One section a template starts with.
    """

    kind:     str
    title:    str
    required: bool
    included: bool
    body:     str
    hint:     str


class TemplateRead(ReadSchema):
    """
    A built-in report template.
    """

    name:          ReportTemplate
    title:         str
    description:   str
    audience:      ReportView
    required_meta: List[str]
    finding_hint:  str
    sections:      List[SectionSpecRead]
