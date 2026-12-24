"""
Policy history, notes and saved directory views of bug bounty programs
(`docs/guides/programs.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


ViewName = Annotated[str, StringConstraints(min_length=1, max_length=64, strip_whitespace=True)]

AssetType = Annotated[str, StringConstraints(min_length=1, max_length=40, pattern=r'^[A-Za-z_]+$')]


class PolicyVersion(ReadSchema):
    """
    A program's policy text as fetched at one time.
    """

    id:         int
    program_id: int
    text:       str
    checksum:   str
    fetched_at: UTCDateTime


class ProgramViewQuery(Schema):
    """
    The directory filters a view keeps; omitted ones are not applied.
    """

    search:       Optional[Annotated[str, StringConstraints(max_length=120)]] = None
    submissions:  Optional[Literal['open', 'paused', 'closed', 'unknown']] = None
    bounties:     Optional[bool] = None
    watched:      Optional[bool] = None
    account_id:   Optional[int] = None
    visibility:   Optional[Literal['public', 'private', 'invited', 'unknown']] = None
    listed:       Optional[bool] = None
    in_use:       Optional[bool] = None
    reported:     Optional[bool] = None
    flags:        Optional[List[Literal['triage_active', 'fast_payments', 'safe_harbor', 'open_scope']]] = Field(default=None, max_length=4)
    asset_type:   Optional[AssetType] = None
    changed_days: Optional[int] = Field(default=None, ge=1, le=365)
    review:       Optional[bool] = None
    sort:         Optional[Literal['name', 'started', 'reports', 'earned', 'scope', 'synced']] = None
    order:        Optional[Literal['asc', 'desc']] = None


class ProgramViewCreate(Schema):
    name:   ViewName
    query:  ProgramViewQuery
    pinned: bool = False


class ProgramViewUpdate(Schema):
    name:   Optional[ViewName] = None
    query:  Optional[ProgramViewQuery] = None
    pinned: Optional[bool] = None


class ProgramViewRead(ReadSchema):
    id:         int
    name:       str
    query:      ProgramViewQuery
    pinned:     bool
    created_at: UTCDateTime


class SyncRunRead(ReadSchema):
    """
    One read from a platform and how it ended.
    """

    id:          int
    account_id:  int
    kind:        Literal['programs', 'scope', 'reports']
    program_id:  Optional[int] = None
    trigger:     str
    outcome:     Literal['ok', 'partial', 'failed']
    counts:      Dict[str, Any] = Field(default_factory=dict)
    error_code:  Optional[str] = None
    error:       Optional[str] = None
    drift:       List[str] = Field(default_factory=list)
    started_at:  UTCDateTime
    finished_at: UTCDateTime
