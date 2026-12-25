"""
Recon schemas (`docs/guides/recon.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


class ReconCreate(Schema):
    """
    A run to start: a host, `host:port` or URL in the workspace's scope.
    With a port only that port is tried, not the common ones.
    Without `active` nothing is sent to the host; only the DNS and public
    records are asked.
    """

    host:   Annotated[str, StringConstraints(min_length=1, max_length=2048)]
    active: bool = True


class ReconStep(ReadSchema):
    """
    One step and how it went.
    """

    name:   str
    active: bool
    state:  Literal['waiting', 'running', 'done', 'skipped', 'failed', 'stopped']
    note:   Optional[str] = None


class ReconCheck(ReadSchema):
    """
    One conclusion of a run.
    """

    id:         str
    title:      str
    state:      Literal['ok', 'info', 'warn', 'bad', 'unknown']
    text:       str = ''
    severity:   str = 'info'
    cwe:        Optional[str] = None
    fix:        Optional[str] = None
    url:        Optional[str] = None
    suspected:  bool = False
    finding_id: Optional[int] = None


class ReconSummary(ReadSchema):
    """
    A run without what it learned.
    """

    id:          int
    host:        str
    port:        Optional[int] = None
    active:      bool
    status:      Literal['running', 'completed', 'cancelled', 'stopped', 'failed']
    actor:       str
    steps:       List[ReconStep]
    issues:      int = 0
    title:       Optional[str] = None
    subdomains:  int = 0
    error:       Optional[str] = None
    created_at:  UTCDateTime
    finished_at: Optional[UTCDateTime] = None


class ReconRead(ReconSummary):
    """
    A run with everything it learned, by step.
    """

    result: Dict[str, Any]
    checks: List[ReconCheck]


class ReconFindingCreate(Schema):
    """
    The conclusion to record as a finding.
    """

    check: Annotated[str, Field(min_length=1, max_length=2200)]


class ReconFindingRead(ReadSchema):
    """
    The finding a conclusion became.
    """

    finding_id: int
    title:      str
