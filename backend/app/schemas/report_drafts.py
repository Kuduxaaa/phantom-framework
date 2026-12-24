"""
Platform report drafts (`docs/guides/programs.md`): prepared here from a
finding, checked, and handed off by the user on the platform.
"""

from typing import Annotated, List, Literal, Optional

from pydantic import StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


Severity = Literal['none', 'low', 'medium', 'high', 'critical']


class DraftUpdate(Schema):
    """
    Changes to a draft; omitted fields keep their value.
    """

    title:    Optional[Annotated[str, StringConstraints(min_length=1, max_length=300, strip_whitespace=True)]] = None
    asset:    Optional[Annotated[str, StringConstraints(max_length=2048, strip_whitespace=True)]] = None
    weakness: Optional[Annotated[str, StringConstraints(max_length=120, strip_whitespace=True)]] = None
    severity: Optional[Severity] = None
    summary:  Optional[Annotated[str, StringConstraints(max_length=50_000)]] = None
    steps:    Optional[Annotated[str, StringConstraints(max_length=50_000)]] = None
    impact:   Optional[Annotated[str, StringConstraints(max_length=50_000)]] = None


class DraftHandoff(Schema):
    """
    The user says they submitted the report on the platform themselves.
    """

    confirm: Literal[True]


class CheckRead(ReadSchema):
    id:       str
    ok:       bool
    blocking: bool
    message:  str


class DraftRead(ReadSchema):
    """
    A draft with its readiness checks, the Markdown to paste and where to
    paste it. `ready` only means no blocking check failed; `handed_off`
    only means the user said they submitted it, not that the platform
    accepted it.
    """

    id:            int
    finding_id:    int
    program_id:    Optional[int] = None
    program_name:  Optional[str] = None
    provider:      Optional[str] = None
    title:         str
    asset:         Optional[str] = None
    weakness:      Optional[str] = None
    severity:      Optional[str] = None
    summary:       Optional[str] = None
    steps:         Optional[str] = None
    impact:        Optional[str] = None
    status:        Literal['draft', 'handed_off']
    handed_off_at: Optional[UTCDateTime] = None
    checks:        List[CheckRead]
    ready:         bool
    markdown:      str
    submit_url:    Optional[str] = None
    external_report_id: Optional[int] = None
    updated_at:    Optional[UTCDateTime] = None
