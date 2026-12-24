"""
Bug bounty accounts, programs and scope snapshots
(`docs/guides/programs.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


Provider = Literal['hackerone', 'bugcrowd']

Secret = Annotated[str, StringConstraints(min_length=1, max_length=500, strip_whitespace=True)]


class AccountCreate(Schema):
    """
    A researcher account: the provider, a label, the API username and
    token. The token is checked before it is kept, and never returned.
    """

    provider: Provider = 'hackerone'
    label:    Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]
    username: Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]
    token:    Secret


class AccountUpdate(Schema):
    label: Optional[Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]] = None
    token: Optional[Secret] = None


class AccountRead(ReadSchema):
    """
    An account without its token: status of the last check
    (`connected`, `auth_failed`, `forbidden`, `unavailable`, `unknown`),
    what the provider offers, and when it was checked and synced.
    """

    id:             int
    provider:       str
    label:          str
    username:       str
    status:         str
    status_message: Optional[str] = None
    capabilities:   List[str] = Field(default_factory=list)
    checked_at:     Optional[UTCDateTime] = None
    synced_at:      Optional[UTCDateTime] = None
    created_at:     Optional[UTCDateTime] = None
    program_count:  int = 0


class SyncResult(BaseModel):
    account:   AccountRead
    added:     int
    updated:   int
    unlisted:  int


class ProgramRead(ReadSchema):
    """
    A program as the provider lists it, with the provider's id and link,
    its states kept apart, whether it is watched, the linked vault, the
    latest scope snapshot's summary and whether the platform names a
    picture for it (served at `/bounty/programs/{id}/picture`).
    """

    id:               int
    account_id:       int
    provider:         str
    provider_id:      str
    handle:           str
    name:             str
    url:              str
    visibility:       str
    submissions:      str
    offers_bounties:  Optional[bool] = None
    currency:         Optional[str] = None
    listed:           bool = True
    watched:          bool = False
    vault_id:         Optional[int] = None
    fetched_at:       Optional[UTCDateTime] = None
    scope_fetched_at: Optional[UTCDateTime] = None
    scope_items:      int = 0
    pending_review:   bool = False
    started_at:       Optional[UTCDateTime] = None
    triage_active:    Optional[bool] = None
    fast_payments:    Optional[bool] = None
    safe_harbor:      Optional[bool] = None
    open_scope:       Optional[bool] = None
    bounty_splitting: Optional[bool] = None
    my_reports:       Optional[int] = None
    my_valid_reports: Optional[int] = None
    my_earned:        Optional[float] = None
    asset_types:      List[str] = Field(default_factory=list)
    scope_changed_at: Optional[UTCDateTime] = None
    has_picture:      bool = False


class ProgramPage(Schema):
    """
    One page of the directory and how many programs match.
    """

    items: List[ProgramRead]
    total: int


class ProgramDetail(ProgramRead):
    """
    A program with its policy, raw fields, your notes, the weakness types
    it lists (`{name, cwe}`) and the report categories it excludes from
    rewards (`{category, details}`), as last read.
    """

    policy:     Optional[str] = None
    raw:        Dict[str, Any] = Field(default_factory=dict)
    notes:      Optional[str] = None
    weaknesses: List[Dict[str, Any]] = Field(default_factory=list)
    exclusions: List[Dict[str, Any]] = Field(default_factory=list)


class ProgramUpdate(Schema):
    """
    Watch a program, or keep private notes on it (Markdown, never sent
    anywhere; an empty string clears them).
    """

    watched: Optional[bool] = None
    notes:   Optional[Annotated[str, StringConstraints(max_length=50_000)]] = None


class SnapshotRead(ReadSchema):
    """
    One scope snapshot: the items, the checksum, the difference from the
    snapshot before, whether it widened scope, and when it was adopted
    into the linked vault.
    """

    id:         int
    program_id: int
    items:      List[Dict[str, Any]]
    checksum:   str
    diff:       Optional[Dict[str, Any]] = None
    widened:    bool = False
    adopted_at: Optional[UTCDateTime] = None
    seen_at:    Optional[UTCDateTime] = None
    fetched_at: Optional[UTCDateTime] = None


class VaultFromProgram(Schema):
    """
    Create a vault from a program's latest scope snapshot. `confirm` must
    be true: the user has read the program's rules and is authorised to
    test what the scope lists.
    """

    confirm: bool = False
    name:    Optional[Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]] = None


class ProgramWorkspace(Schema):
    """
    Test within a program's latest scope in an existing vault. `confirm`
    must be true, as when creating a vault from the program.
    """

    vault_id: int
    confirm:  bool = False


class InboxItem(BaseModel):
    """
    A scope change not marked seen: the program, the snapshot with its
    difference, and whether it waits for adoption into a vault.
    """

    program_id:     int
    program_name:   str
    handle:         str
    vault_id:       Optional[int] = None
    pending_review: bool = False
    snapshot:       SnapshotRead


class InboxSeen(Schema):
    snapshot_ids: List[int] = Field(min_length=1, max_length=200)


class ExternalReportRead(ReadSchema):
    """
    A synced report: the platform's id, title, own state value (as
    given), program, severity, link, times, and the local findings linked
    to it.
    """

    id:             int
    account_id:     int
    provider:       str
    provider_id:    str
    title:          str
    state:          str
    url:            str
    program_handle: Optional[str] = None
    severity:       Optional[str] = None
    reported_at:    Optional[UTCDateTime] = None
    closed_at:      Optional[UTCDateTime] = None
    synced_at:      Optional[UTCDateTime] = None
    finding_ids:    List[int] = Field(default_factory=list)


class ReportSyncResult(BaseModel):
    added:         int
    state_changes: int
    total:         int


class FindingReportLink(Schema):
    report_id: Optional[int] = None
