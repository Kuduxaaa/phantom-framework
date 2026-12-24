"""
Private engagements (`docs/guides/programs.md`): a program kept by hand,
its rules, a scope file and the record of who authorized the testing.
"""

from datetime import date
from typing import Annotated, Optional

from pydantic import Field, StringConstraints, model_validator

from app.schemas.common import Schema


class Authorization(Schema):
    """
    Who authorized the testing and for how long. The dates become the
    engagement window of a workspace made from it.
    """

    granted_by: Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
    reference:  Optional[Annotated[str, StringConstraints(max_length=500, strip_whitespace=True)]] = None
    starts_on:  Optional[date] = None
    ends_on:    Optional[date] = None
    note:       Optional[Annotated[str, StringConstraints(max_length=2000)]] = None

    @model_validator(mode='after')
    def ordered(self) -> 'Authorization':
        if self.starts_on and self.ends_on and self.ends_on < self.starts_on:
            raise ValueError('The authorization cannot end before it starts')

        return self


class ManualEngagement(Schema):
    """
    A private engagement: its name, the link to its source (contract,
    ticket, program page), its rules (Markdown), the scope file (lines,
    CSV or JSON) and the authorization record.
    """

    name:          Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
    url:           Optional[Annotated[str, StringConstraints(max_length=500, pattern=r'^https?://\S+$')]] = None
    policy:        Optional[Annotated[str, StringConstraints(max_length=200_000)]] = None
    scope:         Annotated[str, StringConstraints(min_length=1, max_length=500_000)]
    authorization: Authorization


class ManualEngagementUpdate(Schema):
    """
    Changes; omitted fields keep their value. A new scope is stored as a
    new snapshot with what changed.
    """

    name:          Optional[Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]] = None
    url:           Optional[Annotated[str, StringConstraints(max_length=500, pattern=r'^https?://\S+$')]] = None
    policy:        Optional[Annotated[str, StringConstraints(max_length=200_000)]] = None
    scope:         Optional[Annotated[str, StringConstraints(min_length=1, max_length=500_000)]] = Field(default=None)
    authorization: Optional[Authorization] = None
