"""
Agents that work together (`docs/agents/team.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.bridge import ApprovalRead
from app.schemas.common import ReadSchema, Schema, UTCDateTime


Duty = Literal['coordinator', 'researcher', 'verifier', 'reporter']

Access = Literal['read', 'test']

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]

Status = Literal['waiting', 'running', 'completed', 'stopped', 'failed']


class TeamAgentCreate(Schema):
    """
    An agent: its name, what it does in the team, how it should work
    (`prompt`), its icon and the skills it uses. Without a provider it
    uses the model the run is started with.
    """

    name:        Name
    duty:        Duty = 'researcher'
    about:       Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] = ''
    prompt:      Annotated[str, StringConstraints(max_length=8000)] = ''
    icon:        Annotated[str, StringConstraints(pattern=r'^[a-z][a-z-]{0,31}$')] = 'agent'
    skills:      List[Annotated[str, StringConstraints(min_length=1, max_length=64)]] = Field(default_factory=list, max_length=12)
    access:      Access = 'read'
    provider_id: Optional[int] = None
    model:       Optional[Annotated[str, StringConstraints(max_length=128)]] = None
    enabled:     bool = True


class TeamAgentUpdate(Schema):
    name:        Optional[Name] = None
    duty:        Optional[Duty] = None
    about:       Optional[Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)]] = None
    prompt:      Optional[Annotated[str, StringConstraints(max_length=8000)]] = None
    icon:        Optional[Annotated[str, StringConstraints(pattern=r'^[a-z][a-z-]{0,31}$')]] = None
    skills:      Optional[List[Annotated[str, StringConstraints(min_length=1, max_length=64)]]] = Field(default=None, max_length=12)
    access:      Optional[Access] = None
    provider_id: Optional[int] = None
    model:       Optional[Annotated[str, StringConstraints(max_length=128)]] = None
    enabled:     Optional[bool] = None


class TeamAgentRead(ReadSchema):
    """
    Attributes:
        key: Set for the agents Phantom starts with.
    """

    id:          int
    key:         Optional[str] = None
    name:        str
    duty:        Duty
    about:       str
    prompt:      str
    icon:        str
    skills:      List[str]
    access:      Access
    provider_id: Optional[int] = None
    model:       Optional[str] = None
    enabled:     bool


class TeamRunCreate(Schema):
    """
    A goal for the team.

    Attributes:
        agents: Who takes part; every agent that is on when left out.
        confirm_sharing: The user agrees that what the agents read goes
            to the provider.
        unattended: Do not ask before calls that send or change something.
    """

    goal:            Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=8000)]
    provider_id:     int
    model:           Optional[Annotated[str, StringConstraints(max_length=128)]] = None
    agents:          Optional[List[int]] = Field(default=None, max_length=12)
    token_limit:     Optional[int] = Field(default=None, ge=20_000, le=1_000_000_000, description='Most tokens for the whole run; none by default.')
    unattended:      bool = False
    confirm_sharing: bool = False


class TeamStepRead(ReadSchema):
    id:              int
    agent_id:        Optional[int] = None
    agent_name:      str
    duty:            Duty
    icon:            str
    kind:            Literal['plan', 'research', 'answer', 'review', 'verify', 'report']
    title:           str
    status:          Status
    conversation_id: Optional[int] = None
    result:          Optional[str] = None
    error:           Optional[str] = None
    tokens:          int = 0
    calls:           int = 0
    doing:           Optional[str] = None
    started_at:      Optional[UTCDateTime] = None
    finished_at:     Optional[UTCDateTime] = None


class TeamClaimRead(ReadSchema):
    id:               int
    step_id:          int
    title:            str
    detail:           str
    severity:         str
    steps:            str
    url:              Optional[str] = None
    evidence:         List[Dict[str, Any]]
    state:            Literal['open', 'confirmed', 'refuted', 'inconclusive']
    reason:           Optional[str] = None
    verdict_evidence: List[Dict[str, Any]]
    verified_by:      Optional[int] = None
    finding_id:       Optional[int] = None


class TeamMessageRead(ReadSchema):
    id:         int
    step_id:    Optional[int] = None
    sender:     str
    recipient:  str
    text:       str
    created_at: UTCDateTime


class TeamRunSummary(ReadSchema):
    id:          int
    goal:        str
    status:      Status
    phase:       str
    confirmed:   int = 0
    error:       Optional[str] = None
    created_at:  UTCDateTime
    finished_at: Optional[UTCDateTime] = None


class TeamRunRead(TeamRunSummary):
    """
    A run with everything it did.

    Attributes:
        approvals: Calls that wait for the user now.
    """

    agents:      List[int]
    unattended:  bool
    token_limit: Optional[int]
    tokens:      int
    report:      Optional[str] = None
    steps:       List[TeamStepRead]
    claims:      List[TeamClaimRead]
    messages:    List[TeamMessageRead]
    approvals:   List[ApprovalRead]


class TeamSay(Schema):
    """
    Something the user tells one agent by name, or everyone.
    """

    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=3000)]
    to:   Name = 'everyone'


class TeamFinding(ReadSchema):
    finding_id: int
