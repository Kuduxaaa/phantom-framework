"""
What recorded traffic shows (`docs/guides/observations.md`).
"""

from typing import Annotated, List, Optional

from pydantic import Field, StringConstraints, model_validator

from app.models import Severity
from app.schemas.common import ReadSchema, Schema


class ObservationRead(ReadSchema):
    """
    One kind of observation on one host.

    Attributes:
        count: Exchanges that show it.
        examples: Up to five, newest first: `flow_id`, `path`, `evidence`.
        finding_id: The open finding recorded from it.
    """

    kind:       str
    host:       str
    title:      str
    severity:   Severity
    cwe:        str
    text:       str
    fix:        str
    count:      int
    examples:   List['ObservationExample']
    finding_id: Optional[int] = None


class ObservationExample(ReadSchema):
    flow_id:  int
    path:     str
    evidence: str


class ObservationsRead(ReadSchema):
    """
    Attributes:
        read: Requests looked at (the newest in scope).
        tokens: Newest requests that carry a JSON Web Token.
    """

    read:   int
    items:  List[ObservationRead]
    tokens: List[int]


class ObservationPick(Schema):
    kind: Annotated[str, StringConstraints(min_length=1, max_length=32)]
    host: Annotated[str, StringConstraints(min_length=1, max_length=262)]


class ObservationFinding(ReadSchema):
    finding_id: int
    title:      str


class TokenCheck(Schema):
    """
    A token to look at: pasted, or the ones a recorded request carries.
    """

    token:   Optional[Annotated[str, StringConstraints(max_length=10_000, strip_whitespace=True)]] = None
    flow_id: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode='after')
    def given(self) -> 'TokenCheck':
        if (self.token is None) == (self.flow_id is None):
            raise ValueError('Give a token or a request')

        return self


class TokenRead(ReadSchema):
    """
    Attributes:
        claims: Names of the claims; their values stay in the request.
        weak_secret: The well-known secret that signed it, masked.
        problems: What is wrong with it, in words.
    """

    algorithm:   str
    claims:      List[str]
    expires_at:  Optional[str] = None
    weak_secret: Optional[str] = None
    problems:    List[str]


class TokenChecks(ReadSchema):
    tried:  int
    tokens: List[TokenRead]
