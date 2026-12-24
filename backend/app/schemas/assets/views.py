"""
Saved asset graph views (`docs/guides/assets.md`, "Saved views and
snapshots").
"""

from typing import Annotated, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


Name = Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]


class GraphViewState(Schema):
    """
    What the graph showed: the page filters, the focus asset and depth,
    whether findings and targets were drawn, the layout and the search.
    """

    type:             Optional[List[str]] = Field(default=None, max_length=20)
    review:           Optional[List[str]] = Field(default=None, max_length=10)
    scope:            Optional[List[str]] = Field(default=None, max_length=10)
    search:           Optional[Annotated[str, StringConstraints(max_length=200)]] = None
    focus:            Optional[int] = Field(default=None, ge=1)
    focus_label:      Optional[Annotated[str, StringConstraints(max_length=300)]] = None
    depth:            int = Field(default=1, ge=1, le=3)
    include_findings: bool = True
    include_targets:  bool = False
    layout:           Literal['force', 'grouped', 'radial'] = 'force'
    highlight:        Optional[Annotated[str, StringConstraints(max_length=200)]] = None


class GraphViewCreate(Schema):
    name:  Name
    state: GraphViewState


class GraphViewUpdate(Schema):
    name:  Optional[Name] = None
    state: Optional[GraphViewState] = None


class GraphViewRead(ReadSchema):
    id:         int
    name:       str
    state:      GraphViewState
    created_at: Optional[UTCDateTime] = None
    updated_at: Optional[UTCDateTime] = None
