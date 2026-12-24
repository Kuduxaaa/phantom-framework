"""
Report Studio (`docs/guides/reports.md`): reports, their sections, frozen
snapshots and reviewer comments, all owned by a vault (ON DELETE
CASCADE).

A section holds Markdown with `[[kind:id]]` references and, for a
finding section, only the finding's id: its fields are read live on
every render, never copied, so a fix to a finding shows in every draft.
Ids of findings, notes and evidence requests carry no foreign key, like
note references: deleting the object never touches a report, and
validation reports it missing. A snapshot freezes the resolved report
(document and Markdown) with a checksum.

Template, status, kind and actor are plain strings (`app.core.reports.
kinds`), so the database needs no enum types.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, false, func, true

from app.database import Base
from app.models.base import BaseModel


class Report(BaseModel):
    """
    One report of a vault.

    `audience` is the default view (`technical` or `executive`).
    `branding` holds org_name, accent_color and footer; `meta` holds
    client, program, tester, start_date, end_date and version. A `final`
    report is locked until it is reopened; `finalized_at` is the time it
    last became final. `actor` is the last writer (`user` or `agent`).
    """

    __tablename__ = 'reports'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)

    title = Column(String(200), nullable=False)
    template = Column(String(16), nullable=False, default='custom', server_default='custom')
    status = Column(String(16), nullable=False, default='draft', server_default='draft')
    audience = Column(String(16), nullable=False, default='technical', server_default='technical')

    branding = Column(JSON, nullable=False, default=dict)
    meta = Column(JSON, nullable=False, default=dict)

    actor = Column(String(8), nullable=False, default='user', server_default='user')
    finalized_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_report_vault', 'vault_id', 'updated_at', 'id'),
    )

    def __repr__(self) -> str:
        """
        Text representation of a report.
        """

        return f'<Report {self.id} (workspace {self.vault_id}, {self.status})>'


class ReportSection(BaseModel):
    """
    One section of a report, in `position` order.

    `finding_id` names the finding a `finding` section shows;
    `evidence_flow_ids` the requests of HTTP history listed as its
    evidence; `note_id` a note whose body is embedded after the
    section's own body.
    """

    __tablename__ = 'report_sections'

    report_id = Column(Integer, ForeignKey('reports.id', ondelete='CASCADE'), nullable=False)

    kind = Column(String(16), nullable=False)
    position = Column(Integer, nullable=False, default=0)
    title = Column(String(200), nullable=False)
    body = Column(Text, nullable=False, default='')
    included = Column(Boolean, nullable=False, default=True, server_default=true())

    finding_id = Column(Integer, nullable=True)
    note_id = Column(Integer, nullable=True)
    evidence_flow_ids = Column(JSON, nullable=False, default=list)

    actor = Column(String(8), nullable=False, default='user', server_default='user')

    __table_args__ = (
        Index('ix_report_section_order', 'report_id', 'position', 'id'),
    )


class ReportSnapshot(Base):
    """
    A frozen version of a report: the resolved document, its technical
    Markdown and the Markdown's SHA-256. Never changed after it is
    written. `number` counts up per report; `reason` is `manual` or
    `final`.
    """

    __tablename__ = 'report_snapshots'

    id = Column(Integer, primary_key=True)
    report_id = Column(Integer, ForeignKey('reports.id', ondelete='CASCADE'), nullable=False)

    number = Column(Integer, nullable=False)
    reason = Column(String(16), nullable=False, default='manual')
    label = Column(String(200), nullable=True)
    status = Column(String(16), nullable=False)
    title = Column(String(200), nullable=False)

    document = Column(JSON, nullable=False)
    markdown = Column(Text, nullable=False)
    checksum = Column(String(64), nullable=False)
    size = Column(Integer, nullable=False, default=0)
    finding_ids = Column(JSON, nullable=False, default=list)

    actor = Column(String(8), nullable=False, default='user')
    created_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_report_snapshot_report', 'report_id', 'number', unique=True),
    )


class ReportComment(BaseModel):
    """
    A reviewer comment on a report, or on one of its sections.

    `author` is `user` or `agent`. Deleting the section deletes its
    comments.
    """

    __tablename__ = 'report_comments'

    report_id = Column(Integer, ForeignKey('reports.id', ondelete='CASCADE'), nullable=False)
    section_id = Column(Integer, ForeignKey('report_sections.id', ondelete='CASCADE'), nullable=True)

    author = Column(String(8), nullable=False, default='user', server_default='user')
    body = Column(Text, nullable=False)
    resolved = Column(Boolean, nullable=False, default=False, server_default=false())
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_report_comment_report', 'report_id', 'id'),
        Index('ix_report_comment_section', 'section_id'),
    )


class ReportStatusEvent(Base):
    """
    One move of a report through review: from and to which status, who
    moved it, whether finalising was forced past validation errors, and
    the reviewer's note. Kept for the report's life; never edited.
    """

    __tablename__ = 'report_status_events'

    id = Column(Integer, primary_key=True)
    report_id = Column(Integer, ForeignKey('reports.id', ondelete='CASCADE'), nullable=False)
    from_status = Column(String(16), nullable=False)
    to_status = Column(String(16), nullable=False)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    forced = Column(Boolean, nullable=False, default=False, server_default=false())
    note = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_report_status_event_report', 'report_id', 'id'),
    )
