"""
Governed workflows (`docs/guides/workflows.md`).
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import UTCDateTime


class Step(BaseModel):
    """
    One step: a node kind, its parameters, where each input comes from
    (`"step_id.output"`) and how often to retry it (0-3).
    """

    model_config = ConfigDict(extra='forbid')

    id:      str = Field(min_length=1, max_length=32)
    kind:    str = Field(min_length=1, max_length=40)
    params:  Dict[str, Any] = Field(default_factory=dict)
    inputs:  Dict[str, str] = Field(default_factory=dict)
    retries: int = 0
    x:       Optional[int] = None
    y:       Optional[int] = None


class Trigger(BaseModel):
    """
    `manual`, `schedule` (every 15 minutes to a week) or `event`
    (`scan.completed`, `finding.created`).
    """

    model_config = ConfigDict(extra='forbid')

    kind:          Literal['manual', 'schedule', 'event']
    every_minutes: Optional[int] = None
    event:         Optional[str] = None


class WorkflowWrite(BaseModel):
    name:        str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    steps:       List[Step] = Field(max_length=30)
    triggers:    List[Trigger] = Field(default_factory=lambda: [Trigger(kind='manual')], max_length=5)
    enabled:     bool = True


class WorkflowPatch(BaseModel):
    name:        Optional[str] = Field(default=None, min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    steps:       Optional[List[Step]] = Field(default=None, max_length=30)
    triggers:    Optional[List[Trigger]] = Field(default=None, max_length=5)
    enabled:     Optional[bool] = None


class WorkflowRead(BaseModel):
    """
    A workflow with its current definition and the problems that keep it
    from running (empty when it can run).
    """

    model_config = ConfigDict(from_attributes=True)

    id:          int
    name:        str
    description: Optional[str] = None
    enabled:     bool
    version:     int
    steps:       List[Dict[str, Any]]
    triggers:    List[Dict[str, Any]]
    template:    Optional[str] = None
    problems:    List[Dict[str, Any]] = Field(default_factory=list)
    created_at:  UTCDateTime
    updated_at:  UTCDateTime


class WorkflowVersionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    version:    int
    steps:      List[Dict[str, Any]]
    triggers:   List[Dict[str, Any]]
    created_at: UTCDateTime


class RunStart(BaseModel):
    dry_run: bool = False


class WorkflowRunRead(BaseModel):
    """
    One run: `queued`, `running`, `awaiting_approval`, `succeeded`,
    `failed` or `cancelled`; `state` per step (status, attempts, outputs,
    error) and the structured `log`.
    """

    model_config = ConfigDict(from_attributes=True)

    id:          int
    workflow_id: int
    version:     int
    trigger:     str
    dry_run:     bool
    status:      str
    state:       Dict[str, Any]
    log:         List[Dict[str, Any]]
    error:       Optional[str] = None
    created_at:  UTCDateTime
    started_at:  Optional[UTCDateTime] = None
    finished_at: Optional[UTCDateTime] = None


class TemplateRead(BaseModel):
    """
    A ready-made workflow: what it does, the capabilities it uses (the
    node kinds), where it comes from and what it needs.
    """

    key:          str
    name:         str
    description:  str
    capabilities: List[str]
    provenance:   str
    requires:     List[str]
    steps:        List[Dict[str, Any]]
    triggers:     List[Dict[str, Any]]
