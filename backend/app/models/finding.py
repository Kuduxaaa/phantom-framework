import enum

from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    String,
    Integer,
    ForeignKey,
    Date,
    DateTime,
    JSON,
    Text,
    Enum as SaEnum,
    Boolean
)

from sqlalchemy.orm import relationship, backref
from app.core.findings.weakness import FindingText
from app.models.base import BaseModel


class Severity(str, enum.Enum):
    """
    Enumeration of finding severity levels.
    """

    INFO     = 'info'
    LOW      = 'low'
    MEDIUM   = 'medium'
    HIGH     = 'high'
    CRITICAL = 'critical'


class FindingStatus(str, enum.Enum):
    """
    Enumeration of finding lifecycle status: `suspected` (a lead not yet
    confirmed, e.g. a passive observation), `new`, `triaging`,
    `validated`, `reported`, `accepted`, `resolved`, `reopened` (a
    resolved finding that a retest shows is back), and the closing states
    `duplicate`, `false_positive`, `wont_fix`.
    """

    SUSPECTED      = 'suspected'
    NEW            = 'new'
    TRIAGING       = 'triaging'
    VALIDATED      = 'validated'
    REPORTED       = 'reported'
    ACCEPTED       = 'accepted'
    RESOLVED       = 'resolved'
    DUPLICATE      = 'duplicate'
    FALSE_POSITIVE = 'false_positive'
    WONT_FIX       = 'wont_fix'
    REOPENED       = 'reopened'


class Finding(BaseModel):
    """
    Represents a discovered vulnerability or security issue.
    """
    
    __tablename__ = 'findings'
    __table_args__ = {'sqlite_autoincrement': True}
    
    scan_id = Column(Integer, ForeignKey('scans.id', ondelete='SET NULL'), nullable=True, index=True)
    scan = relationship('Scan', backref=backref('findings', passive_deletes=True))
    
    target_id = Column(Integer, ForeignKey('targets.id', ondelete='CASCADE'), nullable=False, index=True)
    target = relationship('Target', backref=backref('findings', cascade='all, delete-orphan'))
    
    signature_id = Column(Integer, ForeignKey('signatures.id', ondelete='SET NULL'), nullable=True)
    signature = relationship('Signature', backref='findings')
    
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(SaEnum(Severity), default=Severity.INFO, nullable=False, index=True)
    status = Column(SaEnum(FindingStatus), default=FindingStatus.NEW, nullable=False)
    
    cvss_score = Column(String(10), nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    cvss_version = Column(String(4), nullable=True)
    cvss_source = Column(String(16), nullable=True)
    cve_id = Column(String(50), nullable=True)
    cwe_id = Column(String(50), nullable=True)
    
    evidence = Column(JSON, default=lambda: {})
    remediation = Column(Text, nullable=True)
    severity_rationale = Column(Text, nullable=True)
    assignee = Column(String(80), nullable=True)
    source = Column(String(16), nullable=False, default='manual', server_default='manual')
    confidence = Column(String(12), nullable=False, default='firm', server_default='firm')
    app_version = Column(String(16), nullable=True)
    external_report_id = Column(Integer, ForeignKey('external_reports.id', ondelete='SET NULL'), nullable=True)
    scope_version = Column(Integer, nullable=True)
    scope_rules = Column(JSON, nullable=True)
    scope_in = Column(Boolean, nullable=True)
    
    affected_url = Column(Text, nullable=True)
    affected_parameter = Column(String(255), nullable=True)
    
    poc = Column(Text, nullable=True)
    
    is_duplicate = Column(Boolean, default=False)
    duplicate_of_id = Column(Integer, ForeignKey('findings.id', ondelete='SET NULL'), nullable=True, index=True)
    
    reported_at = Column(DateTime(timezone=True), nullable=True)

    remediation_due = Column(Date, nullable=True)
    risk_accepted_reason = Column(Text, nullable=True)
    risk_accepted_by = Column(String(80), nullable=True)
    risk_accepted_until = Column(Date, nullable=True)
    risk_accepted_at = Column(DateTime(timezone=True), nullable=True)
    bounty_amount = Column(Integer, nullable=True)

    @property
    def report_text(self) -> FindingText:
        """Read legacy generated disclosures without rewriting the stored finding."""
        text = FindingText(self.title, self.description, self.remediation)
        if self.source == 'scan' and self.cwe_id == 'CWE-200' and isinstance(self.evidence, dict):
            return text.from_disclosure(self.evidence)
        return text
    
    def __repr__(self) -> str:
        """
        Text representation of Finding.
        """
        
        return f'<Finding {self.severity}: {self.title}>'
    
    def mark_false_positive(self) -> None:
        """
        Mark finding as false positive.
        """

        self.status = FindingStatus.FALSE_POSITIVE
    
    def mark_reported(self) -> None:
        """
        Mark finding as reported, recording the time in UTC.

        The first report time is kept when the finding is reported again.
        """

        self.status = FindingStatus.REPORTED

        if self.reported_at is None:
            self.reported_at = datetime.now(timezone.utc)
