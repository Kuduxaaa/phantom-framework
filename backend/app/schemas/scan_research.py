"""
Schemas of a scan's research stage (`docs/guides/scan-research.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints, field_validator

from app.schemas.bridge.tasks import ApprovalRead
from app.schemas.common import ReadSchema, Schema, UTCDateTime


Said = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=3000)]

State = Literal['open', 'testing', 'needs_input', 'checking', 'confirmed', 'refuted', 'inconclusive', 'dropped']


class ProofRequestRead(ReadSchema):
    """
    The request of a proof, as the user reads it. The status code is
    what this request returned — so the user can see the proof's outcome
    alongside its setup, not just what was sent. The headers are the
    request headers that demonstrated the vulnerability (Authorization,
    X-Webhook-Signature, Content-Type, custom headers) — for header-based
    vulnerabilities the headers ARE the attack vector. The account says
    who sent it: `scan` for the scan's own, `none` for nobody, or the id
    of a session account, with its name. None in findings from before it
    was kept.
    """

    method:      str
    url:         str
    headers:     Optional[str] = None
    body:        Optional[str] = None
    status_code: Optional[int] = None
    account:      Optional[str] = None
    account_name: Optional[str] = None

    @field_validator('headers', mode='before')
    @classmethod
    def _coerce_headers(cls, value: Any) -> Any:
        # HypothesisRead.model_validate(row) maps the hypothesis's proof
        # (a Request model with headers as a dict) to ProofRequestRead.
        # Coerce a dict to a string before validation so the mapping works.
        if isinstance(value, dict):
            return '\n'.join(f'{name}: {val}' for name, val in value.items()) or None

        return value


class ExpectCheckRead(ReadSchema):
    """
    One check of a proof, as the user reads it.
    """

    type:     str
    part:     Optional[str] = None
    words:    List[str] = Field(default_factory=list)
    status:   List[int] = Field(default_factory=list)
    regex:    List[str] = Field(default_factory=list)
    size:     List[int] = Field(default_factory=list)
    dsl:      List[str] = Field(default_factory=list)
    callback: Optional[str] = None
    negative: bool = False


class ExtractorRead(ReadSchema):
    """
    One extractor of a proof step: a value captured from the response
    into a named variable, used as {{name}} in the next step.
    """

    name:      str
    type:      str
    regex:     List[str] = Field(default_factory=list)
    header:    Optional[str] = None
    json_path: List[str] = Field(default_factory=list)


class ProofStepRead(ReadSchema):
    """
    One step of a multi-step proof, as the user reads it. The extractors
    show how this step's response feeds the next — the chaining logic
    that makes a multi-step proof reproducible from the finding alone.
    """

    request:    ProofRequestRead
    extractors: List[ExtractorRead] = Field(default_factory=list)


class CheckResultRead(ReadSchema):
    """
    One check's pass/fail per flow, as the user reads it. The `held`
    list is [first request, second request, control, control again] —
    True when the check passed for that flow; findings from before the
    control was repeated have three. The description is neutral, so the
    same row reads correctly whether the check held or not.
    """

    check: str
    held:  List[bool] = Field(default_factory=list)


class ProofRead(ReadSchema):
    """
    The proof that backs a confirmed finding: the request, the checks on
    its answer, the control that must not pass them, and — when the
    proof needs state first — the steps that establish it. The matrix
    shows which checks each flow passed, so the user can verify the
    proof's discriminating power at a glance — including callback checks
    the user cannot evaluate in the UI (no OOB access). The caveats are
    what the proof leaves open although it holds; a finding with any is
    tentative.
    """

    request: ProofRequestRead
    expect:  List[ExpectCheckRead]
    control: ProofRequestRead
    steps:   List[ProofStepRead] = Field(default_factory=list)
    matrix:  List[CheckResultRead] = Field(default_factory=list)
    caveats: List[str] = Field(default_factory=list)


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
    proof:      Optional[ProofRead] = None
    created_at: Optional[UTCDateTime] = None


class ResearchStepRead(ReadSchema):
    id:            int
    hypothesis_id: Optional[int] = None
    kind:          str
    why:           str
    outcome:       Optional[str] = None
    flow_id:       Optional[int] = None
    request_method:  Optional[str] = None
    request_url:     Optional[str] = None
    request_excerpt: Optional[str] = None
    response_status: Optional[int] = None
    response_duration_ms: Optional[int] = None
    response_excerpt: Optional[str] = None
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
