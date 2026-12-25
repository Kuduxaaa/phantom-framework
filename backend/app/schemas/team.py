"""
The agents a conversation can call (`docs/agents/team.md`).
"""

from typing import Annotated, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema


Duty = Literal['researcher', 'verifier']

Access = Literal['read', 'test']

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=60)]


class TeamAgentCreate(Schema):
    """
    An agent: its name, what it is for, how it should work
    (`prompt`), its icon and the skills it uses. Without a provider it
    uses the model of the conversation that calls it.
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
