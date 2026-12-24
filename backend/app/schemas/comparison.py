"""
Comparison schemas (`docs/guides/comparer.md`).
"""

from typing import Annotated, List, Literal, Optional

from pydantic import Field, StringConstraints, field_validator

from app.core.comparer.limits import DEFAULT_IGNORED, MAX_HEADER_NAME_CHARS, MAX_IGNORED_HEADERS, MAX_NOTE_CHARS, MAX_TITLE_CHARS
from app.schemas.common import ReadSchema, Schema, UTCDateTime


Title = Annotated[str, StringConstraints(min_length=1, max_length=MAX_TITLE_CHARS, strip_whitespace=True)]

NoteText = Annotated[str, StringConstraints(max_length=MAX_NOTE_CHARS)]

HeaderName = Annotated[str, StringConstraints(
    min_length       = 1,
    max_length       = MAX_HEADER_NAME_CHARS,
    strip_whitespace = True,
    pattern          = r"^:?[!#$%&'*+.^_`|~0-9A-Za-z-]+$",
)]

FlowRef = Annotated[int, Field(ge=1)]

Part = Literal['request', 'response']

View = Literal['split', 'unified', 'bytes']


class ComparisonOptions(Schema):
    """
    How two flows are compared. In a change, only the given fields
    change; the others keep their stored values.

    Attributes:
        part: Compare the requests or the responses.
        view: Side by side, unified, or bytes (hex and ASCII).
        body_only: Leave out the start line and headers.
        pretty: Format JSON bodies before comparing.
        ignore_whitespace: Lines that differ only in spacing are equal.
        collapse: Fold long unchanged stretches.
        ignored_headers: Header names left out of the diff, lower-case.
    """

    part:              Part = 'response'
    view:              View = 'split'
    body_only:         bool = False
    pretty:            bool = True
    ignore_whitespace: bool = False
    collapse:          bool = True
    ignored_headers:   List[HeaderName] = Field(default_factory=lambda: list(DEFAULT_IGNORED), max_length=MAX_IGNORED_HEADERS)

    @field_validator('ignored_headers')
    @classmethod
    def lower_unique(cls, names: List[str]) -> List[str]:
        """
        Header names lower-cased, each once, in the order given.
        """

        return list(dict.fromkeys(name.lower() for name in names))


class ComparisonCreate(Schema):
    """
    A new saved comparison of two flows of the workspace; either side may be
    empty.
    """

    title:         Title
    left_flow_id:  Optional[FlowRef] = None
    right_flow_id: Optional[FlowRef] = None
    options:       ComparisonOptions = Field(default_factory=ComparisonOptions)
    note:          Optional[NoteText] = None
    pinned:        bool = False


class WorkingUpdate(Schema):
    """
    The working comparison's sides and options; omitted fields are
    unchanged, an explicit null empties a side.
    """

    left_flow_id:  Optional[FlowRef] = None
    right_flow_id: Optional[FlowRef] = None
    options:       Optional[ComparisonOptions] = None


class ComparisonUpdate(WorkingUpdate):
    """
    Changes to a comparison; omitted fields are unchanged. An explicit
    null empties a side or clears the note. `title` and `pinned` apply
    to saved comparisons only.
    """

    title:  Optional[Title] = None
    note:   Optional[NoteText] = None
    pinned: Optional[bool] = None


class ComparisonFlow(ReadSchema):
    """
    One side of a comparison: what its flow is, without bodies.

    `missing` is true when the flow is no longer in history (deleted or
    pruned); the other fields are then those recorded when it was
    placed.
    """

    id:            int
    method:        str
    scheme:        str
    host:          str
    port:          int
    path:          str
    status_code:   Optional[int] = None
    request_size:  int = 0
    response_size: int = 0
    captured_at:   Optional[str] = None
    missing:       bool = False


class ComparisonRead(ReadSchema):
    """
    A comparison with the summaries of its two flows.
    """

    id:            int
    title:         Optional[str] = None
    saved:         bool
    pinned:        bool
    left_flow_id:  Optional[int] = None
    right_flow_id: Optional[int] = None
    left:          Optional[ComparisonFlow] = None
    right:         Optional[ComparisonFlow] = None
    options:       ComparisonOptions
    note:          Optional[str] = None
    actor:         str
    created_at:    Optional[UTCDateTime] = None
    updated_at:    Optional[UTCDateTime] = None
