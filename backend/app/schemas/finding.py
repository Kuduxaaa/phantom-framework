"""
Finding schemas.
"""

import re

from datetime import date
from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import BaseModel, BeforeValidator, Field, StringConstraints, computed_field, field_validator

from app.core.findings.remediation import acceptance_active, overdue
from app.core.findings.normalize import normal_cve, normal_cwe, normal_title
from app.core.findings.standards import standards_of
from app.models import FindingStatus, Severity
from app.schemas.common import LongText, ReadSchema, Schema, UTCDateTime


Title = Annotated[str, StringConstraints(min_length=1, max_length=500)]

ShortCode = Annotated[str, StringConstraints(max_length=50)]

CvssVector = Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]


def plain_score(value: Any) -> Any:
    """
    A CVSS score as written ("9.8"): a number from 0 to 10 with one
    decimal at most; empty means none.
    """

    if value is None or value == '':
        return None

    text = str(value).strip()

    if not re.fullmatch(r'(?:10(?:\.0)?|\d(?:\.\d)?)', text, re.ASCII):
        raise ValueError('A CVSS score is a number from 0.0 to 10.0')

    return f'{float(text):.1f}'


CvssScore = Annotated[Optional[str], BeforeValidator(plain_score)]

Assignee = Annotated[str, StringConstraints(max_length=80, strip_whitespace=True)]

Confidence = Literal['tentative', 'firm', 'certain']


class FindingCreate(Schema):
    """
    Payload for recording a finding manually.
    """

    target_id:          int
    title:              Title
    severity:           Severity = Severity.INFO
    description:        Optional[LongText] = None
    affected_url:       Optional[LongText] = None
    affected_parameter: Optional[Annotated[str, StringConstraints(max_length=255)]] = None
    poc:                Optional[LongText] = None
    remediation:        Optional[LongText] = None
    cvss_score:         Optional[CvssScore] = None
    cvss_vector:        Optional[CvssVector] = None
    cwe_id:             Optional[ShortCode] = None
    cve_id:             Optional[ShortCode] = None
    severity_rationale: Optional[LongText] = None
    confidence:         Confidence = 'firm'

    @field_validator('title')
    @classmethod
    def tidy_title(cls, value: str) -> str:
        title = normal_title(value)

        if not title:
            raise ValueError('A title is needed')

        return title

    @field_validator('cwe_id')
    @classmethod
    def tidy_cwe(cls, value: Optional[str]) -> Optional[str]:
        return normal_cwe(value)

    @field_validator('cve_id')
    @classmethod
    def tidy_cve(cls, value: Optional[str]) -> Optional[str]:
        return normal_cve(value)

    @field_validator('affected_url')
    @classmethod
    def safe_affected_url(cls, value: Optional[str]) -> Optional[str]:
        if value and re.match(r'\s*(?:javascript|data|vbscript)\s*:', value, re.IGNORECASE):
            raise ValueError('An affected URL cannot be a javascript:, data: or vbscript: URL')

        if value and '://' not in value and re.search(r'\s', value.strip()):
            raise ValueError('An affected URL is an address such as https://example.com/path, or a path')

        return value


class FindingUpdate(Schema):
    """
    Payload for triaging or editing a finding; omitted fields are unchanged.
    """

    status:        Optional[FindingStatus] = None
    severity:      Optional[Severity] = None
    title:         Optional[Title] = None
    description:   Optional[LongText] = None
    remediation:   Optional[LongText] = None
    poc:           Optional[LongText] = None
    bounty_amount: Optional[int] = Field(default=None, ge=0)
    cvss_vector:   Optional[CvssVector] = None
    cvss_score:    Optional[CvssScore] = None
    severity_rationale: Optional[LongText] = None
    assignee:      Optional[Assignee] = None
    confidence:    Optional[Confidence] = None
    remediation_due: Optional[date] = None

    @field_validator('status', 'severity', 'title', mode='before')
    @classmethod
    def never_empty(cls, value: Any) -> Any:
        if value is None:
            raise ValueError('A finding always has one; leave it out to keep it')

        return value

    @field_validator('title')
    @classmethod
    def tidy_title(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None

        title = normal_title(value)

        if not title:
            raise ValueError('A title is needed')

        return title


class FindingBatch(Schema):
    """
    One status, severity or assignee for many findings of a workspace. An
    empty or null `assignee`, when sent, unassigns them.
    """

    ids:      List[int] = Field(min_length=1, max_length=500)
    status:   Optional[FindingStatus] = None
    severity: Optional[Severity] = None
    assignee: Optional[Assignee] = None


class FindingBatchResult(ReadSchema):
    updated: int


class StandardRead(Schema):
    """
    A standard a finding relates to through its CWE.
    """

    framework: str
    id:        str
    title:     str
    url:       str


class FindingRead(ReadSchema):
    """
    Finding as returned by the API.
    """

    id:                 int
    target_id:          int
    target_identifier:  Optional[str] = None
    scan_id:            Optional[int] = None
    signature_id:       Optional[int] = None
    title:              str
    severity:           Severity
    status:             FindingStatus
    description:        Optional[str] = None
    affected_url:       Optional[str] = None
    affected_parameter: Optional[str] = None
    poc:                Optional[str] = None
    remediation:        Optional[str] = None
    evidence:           Optional[Dict[str, Any]] = None
    cvss_score:         Optional[str] = None
    cvss_vector:        Optional[str] = None
    cvss_version:       Optional[Literal['3.1', '4.0']] = None
    cvss_source:        Optional[Literal['computed', 'provided']] = None
    severity_rationale: Optional[str] = None
    assignee:           Optional[str] = None
    source:             str = 'manual'
    confidence:         str = 'firm'
    app_version:        Optional[str] = None
    external_report_id: Optional[int] = None
    scope_version:      Optional[int] = None
    scope_rules:        Optional[Dict[str, Any]] = None
    scope_in:           Optional[bool] = None
    is_duplicate:       bool = False
    duplicate_of_id:    Optional[int] = None
    cwe_id:             Optional[str] = None
    cve_id:             Optional[str] = None
    bounty_amount:      Optional[int] = None
    reported_at:        Optional[UTCDateTime] = None
    created_at:         Optional[UTCDateTime] = None
    updated_at:         Optional[UTCDateTime] = None
    remediation_due:    Optional[date] = None
    risk_accepted_reason: Optional[str] = None
    risk_accepted_by:   Optional[str] = None
    risk_accepted_until: Optional[date] = None
    risk_accepted_at:   Optional[UTCDateTime] = None

    @computed_field
    @property
    def risk_accepted(self) -> bool:
        """
        A risk acceptance is in force.
        """

        return acceptance_active(self.risk_accepted_until, date.today())

    @computed_field
    @property
    def overdue(self) -> bool:
        """
        Open, past its remediation due date, and no acceptance in force.
        """

        return overdue(self.status, self.remediation_due, self.risk_accepted_until, date.today())

    @computed_field
    @property
    def standards(self) -> List[StandardRead]:
        """
        The OWASP Top 10:2021 category and related PCI DSS v4.0 6.2.4
        attack type of its CWE: cross-references, not compliance.
        """

        return [StandardRead(**vars(item)) for item in standards_of(self.cwe_id)]


class FindingEventRead(ReadSchema):
    """
    One change of a finding: which field, the values before and after
    (a rationale is cut to 500 characters here), who made it and when.
    """

    id:         int
    finding_id: int
    field:      Literal['status', 'severity', 'cvss', 'rationale', 'assignee', 'duplicate', 'confidence', 'due', 'risk', 'retest']
    before:     Optional[str] = None
    after:      Optional[str] = None
    actor:      str
    created_at: Optional[UTCDateTime] = None


class FindingMerge(Schema):
    """
    The finding this one duplicates.
    """

    into_id: int


class DuplicateGroup(ReadSchema):
    """
    Findings that share a duplicate key and are not merged yet: why, the
    oldest (the suggested primary) and every member, oldest first.
    """

    key:        str
    reason:     str
    primary_id: int
    findings:   List[FindingRead]


class FindingRequestLink(Schema):
    """
    A request of the workspace's history to link to a finding as evidence.
    """

    flow_id: int
    note:    Optional[Annotated[str, StringConstraints(max_length=200, strip_whitespace=True)]] = None


class FindingRequestRead(BaseModel):
    """
    A request linked to a finding: its request line, status, when it was
    captured, the note, who linked it and when.
    """

    flow_id:     int
    note:        Optional[str] = None
    actor:       str
    linked_at:   Optional[UTCDateTime] = None
    method:      str
    url:         str
    status_code: Optional[int] = None
    captured_at: Optional[UTCDateTime] = None
    sha256:      Optional[str] = None
    intact:      Optional[bool] = None
    app_version: Optional[str] = None


class RiskAcceptance(Schema):
    """
    An exception for a finding: why the risk is accepted, who approved
    it, and until when (at most a year from today).
    """

    reason:      str = Field(min_length=10, max_length=2000)
    approved_by: str = Field(min_length=1, max_length=80)
    until:       date
