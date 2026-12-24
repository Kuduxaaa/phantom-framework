"""
Asset schemas (`docs/guides/assets.md`): reads, pages, counts and changes.
"""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints
from typing_extensions import Annotated

from app.schemas.annotations.fields import Note
from app.schemas.assets.fields import AssetIds, AssetValue, CustomFields, Review, TypeName
from app.schemas.common import Schema, UTCDateTime


class SourceSummary(BaseModel):
    """
    Observations of one source kind.

    Attributes:
        count: Observations, the ones past the stored bound included.
        confidence: Strongest observation of this kind.
        last_seen: Latest observation of this kind.
    """

    count:      int = 0
    confidence: float = 0.0
    last_seen:  Optional[str] = None


class AssetSummary(BaseModel):
    """
    An asset as lists show it.

    Attributes:
        finding_count: Findings that affect it.
        bookmarked: Its annotation's bookmark.
        tag_ids: Its annotation's tags.
        has_note: Its annotation has a note.
    """

    id:                int
    type:              TypeName
    key:               str
    value:             str
    host:              Optional[str] = None
    review:            Review
    scope:             str
    active:            bool
    confidence:        float
    observation_count: int
    first_seen_at:     UTCDateTime
    last_seen_at:      UTCDateTime
    reviewed_at:       Optional[UTCDateTime] = None
    origin:            str
    actor:             str
    sources:           Dict[str, SourceSummary] = {}
    attributes:        Dict[str, Any] = {}
    custom_fields:     Dict[str, str] = {}
    ownership:         str = 'unverified'
    ownership_method:  Optional[str] = None
    ownership_note:    Optional[str] = None
    ownership_at:      Optional[UTCDateTime] = None
    finding_count:     int = 0
    bookmarked:        bool = False
    tag_ids:           List[int] = []
    has_note:          bool = False


class AssetPage(BaseModel):
    """
    One page of assets, the filter's total and the cursor of the next
    page (None on the last).
    """

    items:       List[AssetSummary]
    total:       int
    next_cursor: Optional[str] = None


class AssetCounts(BaseModel):
    """
    A workspace's inventory at a glance, and how far its sync has read.

    Attributes:
        pending_flows: Flows captured since the last sync.
    """

    total:          int
    by_type:        Dict[str, int]
    by_review:      Dict[str, int]
    by_scope:       Dict[str, int]
    inactive:       int
    pending_flows:  int
    flow_watermark: int
    synced_at:      Optional[UTCDateTime] = None
    rebuilt_at:     Optional[UTCDateTime] = None


class ObservationRead(BaseModel):
    """
    One piece of evidence. `exists` says whether the source record (a
    flow, scan, finding or target) is still stored; null for imports,
    manual entries and agent proposals.
    """

    id:          int
    source_kind: str
    source_ref:  str
    source_id:   Optional[int] = None
    observed_at: UTCDateTime
    confidence:  float
    details:     Dict[str, Any] = {}
    exists:      Optional[bool] = None


class ObservationPage(BaseModel):
    """
    A page of an asset's observations, newest first.
    """

    items:       List[ObservationRead]
    next_cursor: Optional[str] = None


class PeerRead(BaseModel):
    """
    The far end of a relation: an asset (with its type), a finding or a
    target; `missing` once it is gone.
    """

    kind:    str
    id:      int
    label:   str
    type:    Optional[str] = None
    missing: bool = False


class RelationRead(BaseModel):
    """
    One edge seen from an asset: `out` leaves it, `in` arrives at it.
    """

    id:                int
    relation:          str
    direction:         str
    peer:              PeerRead
    origin:            str
    sources:           Dict[str, int] = {}
    confidence:        float
    observation_count: int
    first_seen_at:     UTCDateTime
    last_seen_at:      UTCDateTime
    details:           Dict[str, Any] = {}


class EventRead(BaseModel):
    """
    One entry of an asset's history.
    """

    id:         int
    kind:       str
    actor:      str
    details:    Dict[str, Any] = {}
    created_at: Optional[UTCDateTime] = None


class AssetLinks(BaseModel):
    """
    How much research references the asset.
    """

    findings: int = 0
    flows:    int = 0
    scans:    int = 0
    targets:  int = 0
    notes:    int = 0


class ProgramScopeItem(BaseModel):
    """
    A scope item of the workspace's bug bounty program that names the
    asset's host, as the latest snapshot states it.
    """

    program_id:   int
    program:      str
    snapshot_id:  int
    identifier:   str
    asset_type:   str
    in_scope:     bool
    bounty:       Optional[bool] = None
    max_severity: Optional[str] = None
    instruction:  Optional[str] = None


class AssetDetail(AssetSummary):
    """
    One asset with its evidence, edges, history and references, and the
    program scope items that name it.
    """

    note:              Optional[str] = None
    observations:      List[ObservationRead] = []
    observations_next: Optional[str] = None
    relations:         List[RelationRead] = []
    history:           List[EventRead] = []
    links:             AssetLinks = AssetLinks()
    program_scope:     List[ProgramScopeItem] = []


class AssetCreate(Schema):
    """
    A manual asset. `review` defaults to `accepted` for the user; agents
    always propose (`discovered`). Refinements by type: `method` for
    endpoints, `name` / `location` for parameters, `kind` / `title` for
    APIs.
    """

    type:          TypeName
    value:         AssetValue
    method:        Optional[Annotated[str, StringConstraints(max_length=16)]] = None
    name:          Optional[Annotated[str, StringConstraints(max_length=128)]] = None
    location:      Optional[Annotated[str, StringConstraints(max_length=16)]] = None
    kind:          Optional[Annotated[str, StringConstraints(max_length=16)]] = None
    title:         Optional[Annotated[str, StringConstraints(max_length=200)]] = None
    review:        Optional[Review] = None
    custom_fields: Optional[CustomFields] = None
    note:          Note = None


class AssetUpdate(Schema):
    """
    A change to an asset. `custom_fields` replaces the map as a whole
    (`{}` clears it); `note` sets the asset's annotation note (null or
    empty removes it). `ownership` records whether its owner was
    verified, with `ownership_method` and `ownership_note`.
    """

    review:           Optional[Review] = None
    custom_fields:    Optional[CustomFields] = None
    note:             Note = None
    ownership:        Optional[Literal['unverified', 'verified', 'disputed', 'not_owned']] = None
    ownership_method: Optional[Literal['dns_txt', 'http_file', 'registrar', 'program_scope', 'contract', 'other']] = None
    ownership_note:   Optional[Annotated[str, StringConstraints(max_length=300, strip_whitespace=True)]] = None


class BulkReview(Schema):
    """
    One review decision for many assets of the workspace.
    """

    ids:    AssetIds
    review: Review


class BulkResult(BaseModel):
    """
    Outcome of a bulk review: the assets whose state changed.
    """

    updated: int
    ids:     List[int] = Field(default_factory=list)
