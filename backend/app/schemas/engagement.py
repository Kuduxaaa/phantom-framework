"""
Engagement rules and authorization decisions (`docs/design/engagement-safety.md`).
"""

from datetime import date
from typing import List, Literal, Optional

from pydantic import Field

from app.schemas.common import ReadSchema, Schema, UTCDateTime


DayName = Literal['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']


class WindowInput(Schema):
    """
    Hours on some days of the week (`HH:MM`); an end before the start runs
    past midnight.
    """

    days:  List[DayName] = Field(min_length=1, max_length=7)
    start: str = Field(pattern=r'^\d{2}:\d{2}$')
    end:   str = Field(pattern=r'^\d{2}:\d{2}$')


class EngagementInput(Schema):
    """
    The rules of a workspace, replaced as a whole.
    """

    active_testing: bool = True
    windows:        List[WindowInput] = Field(default_factory=list, max_length=14)
    timezone:       str = Field(default='UTC', max_length=64)
    starts_on:      Optional[date] = None
    ends_on:        Optional[date] = None
    daily_budget:   Optional[int] = Field(default=None, ge=1, le=100_000_000)


class Window(ReadSchema):
    days:  List[DayName]
    start: str
    end:   str


class EngagementToday(ReadSchema):
    """
    Today's count in the engagement's zone.
    """

    day:       date
    used:      int
    remaining: Optional[int] = None


class EngagementRefusalRead(ReadSchema):
    code:    str
    message: str


class EngagementRead(ReadSchema):
    """
    The rules, their version, today's usage, and whether active work would
    be refused right now and why.
    """

    active_testing: bool
    windows:        List[Window]
    timezone:       str
    starts_on:      Optional[date] = None
    ends_on:        Optional[date] = None
    daily_budget:   Optional[int] = None
    paused_reason:  Optional[str] = None
    policy_version: int
    today:          EngagementToday
    refused_now:    Optional[EngagementRefusalRead] = None


class DecisionRead(ReadSchema):
    """
    One decision of the engagement gate.
    """

    id:             int
    created_at:     UTCDateTime
    actor:          Literal['user', 'agent']
    agent_id:       Optional[int] = None
    operation:      str
    host:           Optional[str] = None
    policy_version: int
    outcome:        Literal['allowed', 'refused']
    reason:         Optional[str] = None
    message:        Optional[str] = None
