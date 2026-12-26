"""
Typed scope entries (`app.core.scope_entries`).
"""

from datetime import date
from typing import Literal, Optional

from pydantic import Field

from app.schemas.common import ReadSchema, Schema, UTCDateTime


Kind = Literal['host', 'wildcard', 'ip', 'cidr', 'url', 'app', 'other']

Effect = Literal['include', 'exclude']

Eligibility = Literal['eligible', 'ineligible', 'unknown']


class ScopeEntryInput(Schema):
    """
    A new entry; the kind is read from the value when left out.
    """

    value:       str = Field(min_length=1, max_length=2048)
    kind:        Optional[Kind] = None
    effect:      Effect = 'include'
    eligibility: Eligibility = 'unknown'
    source:      str = Field(default='manual', max_length=48)
    note:        Optional[str] = Field(default=None, max_length=1000)
    starts_on:   Optional[date] = None
    ends_on:     Optional[date] = None


class ScopeEntryPatch(Schema):
    """
    Changes to an entry; fields left out stay.
    """

    value:       Optional[str] = Field(default=None, min_length=1, max_length=2048)
    kind:        Optional[Kind] = None
    effect:      Optional[Effect] = None
    eligibility: Optional[Eligibility] = None
    note:        Optional[str] = Field(default=None, max_length=1000)
    starts_on:   Optional[date] = None
    ends_on:     Optional[date] = None


class ScopeCheck(ReadSchema):
    """
    Whether an address is in the workspace's scope, for pre-submit feedback;
    mirrors the check a scan start makes.
    """

    enabled:  bool
    in_scope: bool
    reason:   Optional[str] = None


class ScopeEntryRead(ReadSchema):
    """
    One entry as stored, with whether it applies today.
    """

    id:          int
    value:       str
    kind:        Kind
    effect:      Effect
    eligibility: Eligibility
    source:      str
    note:        Optional[str] = None
    starts_on:   Optional[date] = None
    ends_on:     Optional[date] = None
    actor:       str
    created_at:  UTCDateTime
    in_effect:   bool
