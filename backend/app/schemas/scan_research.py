"""
Schemas of a scan's research stage (`docs/guides/scan-research.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.bridge.tasks import ApprovalRead
from app.schemas.common import ReadSchema, Schema, UTCDateTime


Said = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=3000)]

State = Literal['open', 'testing', 'needs_input', 'checking', 'confirmed', 'refuted', 'inconclusive', 'dropped']


class ResearchModel(ReadSchema):
    """
    The model scans research with.

    Attributes:
        decided: The user chose a model, or chose none.
        ready: Scans research with it now.
        missing: Why they do not (`no_model`, `model_off`).
    """

    provider_id:   Optional[int] = None
    provider_name: Optional[str] = None
    model:         Optional[str] = None
    decided:       bool = False
    ready:         bool = False
    missing:       Optional[str] = None


class ResearchModelIn(Schema):
    """
    Choose the model; `provider_id` null leaves research out of scans.
    `confirm_sharing` says the user agrees that what a scan reads goes to
    that provider.
    """

    provider_id:     Optional[int] = Field(default=None, ge=1)
    model:           Optional[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]] = None
    confirm_sharing: bool = False


class HypothesisRead(ReadSchema):
    id:         int
    statement:  str
    because:    str
    confirm_if: str
    refute_if:  str
    severity:   str
    priority:   int
    url:        Optional[str] = None
    causes:     List[Dict[str, Any]]
    basis:      List[Dict[str, Any]]
    evidence:   List[Dict[str, Any]]
    state:      State
    reason:     Optional[str] = None
    question:   Optional[str] = None
    answer:     Optional[str] = None
    finding_id: Optional[int] = None
    created_at: Optional[UTCDateTime] = None


class ResearchStepRead(ReadSchema):
    id:            int
    hypothesis_id: Optional[int] = None
    kind:          str
    why:           str
    outcome:       Optional[str] = None
    flow_id:       Optional[int] = None
    created_at:    Optional[UTCDateTime] = None


class ScanResearch(ReadSchema):
    """
    What a scan's research thought and did.

    Attributes:
        live: It is going on now.
        approvals: Requests that wait for the user's yes.
        steps: The newest steps, oldest first.
    """

    scan_id:      int
    live:         bool
    objective:    str = ''
    requests:     int
    max_requests: int
    tokens:       int
    max_tokens:   int
    hypotheses:   List[HypothesisRead]
    steps:        List[ResearchStepRead]
    approvals:    List[ApprovalRead]


class ResearchSay(Schema):
    text: Said


class HypothesisChange(Schema):
    """
    What the user wants done with a hypothesis.
    """

    action: Literal['next', 'drop']
