"""
Private execution environments and the worker protocol
(`docs/guides/execution-environments.md`).
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.common import UTCDateTime


class EnvironmentCreate(BaseModel):
    """
    An environment to approve: its name, the workspace it may scan and the
    networks (CIDR or single addresses) it may send requests to.
    """

    name:      str = Field(min_length=1, max_length=80)
    networks:  List[str] = Field(min_length=1, max_length=32)


class EnvironmentUpdate(BaseModel):
    name:      Optional[str] = Field(default=None, min_length=1, max_length=80)
    networks:  Optional[List[str]] = Field(default=None, min_length=1, max_length=32)
    enabled:   Optional[bool] = None


class EnvironmentRead(BaseModel):
    """
    An environment; the token is never shown again after it is made.
    `queued` and `running` count its scans.
    """

    id:           int
    name:         str
    token_prefix: str
    networks:     List[str]
    enabled:      bool
    last_seen_at: Optional[UTCDateTime] = None
    created_at:   UTCDateTime
    queued:       int = 0
    running:      int = 0


class EnvironmentSecret(BaseModel):
    """
    A new or rotated environment with its token, shown once.
    """

    environment: EnvironmentRead
    token:       str


class WorkerClaim(BaseModel):
    """
    A scan handed to a worker: what to scan, the workspace's scope rules, the
    environment's networks, prepared signatures and a first request lease.
    """

    scan_id:    int
    base_url:   str
    config:     Dict[str, Any]
    scope:      Dict[str, Any]
    networks:   List[str]
    signatures: List[Dict[str, Any]] = Field(default_factory=list)


class WorkerLog(BaseModel):
    level: Literal['info', 'warn', 'error'] = 'info'
    text:  str = Field(max_length=2000)


class WorkerProgress(BaseModel):
    stage: str = Field(max_length=40)
    done:  int = Field(ge=0)
    total: int = Field(ge=0)


class WorkerFinding(BaseModel):
    """
    A finding an engine reported in the worker.
    """

    title:              str = Field(max_length=300)
    severity:           Literal['info', 'low', 'medium', 'high', 'critical']
    affected_url:       Optional[str] = Field(default=None, max_length=2048)
    signature_pk:       Optional[int] = None
    description:        Optional[str] = Field(default=None, max_length=20000)
    remediation:        Optional[str] = Field(default=None, max_length=20000)
    affected_parameter: Optional[str] = Field(default=None, max_length=300)
    cwe_id:             Optional[str] = Field(default=None, max_length=20)
    evidence:           Optional[Dict[str, Any]] = None
    confidence:         Optional[str] = Field(default=None, max_length=20)


class WorkerLease(BaseModel):
    count: int = Field(ge=1, le=100)


class WorkerLeaseRead(BaseModel):
    """
    Requests the worker may send now; `refused` says why none were.
    """

    granted:   int
    refused:   Optional[str] = None
    cancelled: bool = False


class WorkerComplete(BaseModel):
    """
    How the scan ended in the worker; `unused` returns leased requests
    that were not sent.
    """

    status:  Literal['completed', 'failed', 'cancelled']
    error:   Optional[str] = Field(default=None, max_length=2000)
    summary: Dict[str, Any] = Field(default_factory=dict)
    unused:  int = Field(default=0, ge=0, le=1000)


class WorkerAck(BaseModel):
    """
    Accepted; `cancelled` tells the worker the user cancelled the scan.
    """

    cancelled: bool = False
