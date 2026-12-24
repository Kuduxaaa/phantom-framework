"""
Payload item schemas.
"""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field, model_validator

from app.core.payloads.limits import MAX_BATCH_ITEMS, MAX_SELECTION_RANGES
from app.models import PayloadActor, PayloadSource
from app.schemas.common import Schema, UTCDateTime
from app.schemas.payloads.collection import CollectionRead
from app.schemas.payloads.fields import RawSchema


SourcePart = Literal['request', 'response', 'url', 'request_headers', 'request_body', 'response_headers', 'response_body']


class ItemSourceInput(Schema):
    """
    Where appended items come from.

    `flow` records the selection's message: `id` is the flow id in the
    route's workspace, and `part` the part of the exchange the text was
    selected in.
    """

    kind: Literal['manual', 'clipboard', 'flow'] = 'manual'
    id:   Optional[int] = Field(default=None, ge=1)
    part: Optional[SourcePart] = None

    @model_validator(mode='after')
    def check_reference(self) -> 'ItemSourceInput':
        """
        A flow source names its flow; other sources name none.
        """

        if self.kind == 'flow' and self.id is None:
            raise ValueError('A flow source needs the flow id')

        if self.kind != 'flow' and (self.id is not None or self.part is not None):
            raise ValueError('Only a flow source takes an id and a part')

        return self


class ItemAppend(RawSchema):
    """
    Payload for adding items: one exact `text` (a selection) or a list of
    `items`. Items go to the end, or before the item `before_id`.
    """

    text:      Optional[str] = None
    items:     Optional[List[str]] = Field(default=None, min_length=1, max_length=MAX_BATCH_ITEMS)
    source:    ItemSourceInput = Field(default_factory=ItemSourceInput)
    before_id: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode='after')
    def one_input(self) -> 'ItemAppend':
        """
        Exactly one of `text` and `items` is given.
        """

        if (self.text is None) == (self.items is None):
            raise ValueError('Send either "text" or "items"')

        return self

    @property
    def values(self) -> List[str]:
        """
        The values to add, in order.
        """

        return [self.text] if self.text is not None else list(self.items or [])


class ItemUpdate(RawSchema):
    """
    Payload for changing one item's value.
    """

    value: str


class ItemEdit(RawSchema):
    """
    One entry of a batch edit.
    """

    id:    int = Field(ge=1)
    value: str


class ItemBatchEdit(RawSchema):
    """
    Payload for changing many items' values at once.
    """

    items: List[ItemEdit] = Field(min_length=1, max_length=MAX_BATCH_ITEMS)


class IndexRange(Schema):
    """
    Items at indexes `start` (inclusive) to `end` (exclusive), in the
    collection's current order.
    """

    start: int = Field(ge=0)
    end:   int = Field(ge=1)

    @model_validator(mode='after')
    def ordered(self) -> 'IndexRange':
        """
        The range is not empty.
        """

        if self.end <= self.start:
            raise ValueError('"end" must be greater than "start"')

        return self


class ItemSelection(Schema):
    """
    Items picked by id, by index range, or all of them.
    """

    ids:    List[int] = Field(default_factory=list, max_length=MAX_BATCH_ITEMS)
    ranges: List[IndexRange] = Field(default_factory=list, max_length=MAX_SELECTION_RANGES)
    all:    bool = False

    @model_validator(mode='after')
    def not_empty(self) -> 'ItemSelection':
        """
        Something is selected.
        """

        if not (self.ids or self.ranges or self.all):
            raise ValueError('Select items by "ids", "ranges" or "all"')

        return self


class NormalizeRequest(Schema):
    """
    Payload for transforming stored items explicitly: trim whitespace,
    drop empty values and remove duplicates (first occurrence wins).
    Without a selection the whole collection is transformed.
    """

    selection:  Optional[ItemSelection] = None
    trim:       bool = False
    drop_empty: bool = False
    dedupe:     bool = False

    @model_validator(mode='after')
    def something_to_do(self) -> 'NormalizeRequest':
        """
        At least one transformation is requested.
        """

        if not (self.trim or self.drop_empty or self.dedupe):
            raise ValueError('Choose at least one of "trim", "drop_empty" and "dedupe"')

        return self


class ItemSourceRead(BaseModel):
    """
    Provenance of an item.
    """

    kind:     PayloadSource
    ref:      Optional[str] = None
    flow_id:  Optional[int] = None
    part:     Optional[str] = None


class ItemRead(BaseModel):
    """
    Item as returned by the API.
    """

    id:            int
    collection_id: int
    position:      int
    value:         str
    size:          int
    source:        ItemSourceRead
    actor:         PayloadActor
    created_at:    Optional[UTCDateTime] = None
    updated_at:    Optional[UTCDateTime] = None


class ItemPage(BaseModel):
    """
    One page of a collection.

    `start` is the index of the first item, for line numbers. Pass
    `next_cursor` back as `cursor` for the next page; it is null on the
    last one.
    """

    collection_id: int
    item_count:    int
    start:         int
    items:         List[ItemRead]
    next_cursor:   Optional[str] = None


class ItemChange(BaseModel):
    """
    Outcome of an item change: how many items it touched and the
    collection afterwards.
    """

    affected:   int
    collection: CollectionRead
