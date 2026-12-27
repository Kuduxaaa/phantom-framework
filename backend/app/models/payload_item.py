import enum

from sqlalchemy import (
    BigInteger,
    Column,
    Enum as SaEnum,
    ForeignKey,
    Index,
    Integer,
    String,
)

from app.models.base import BaseModel
from app.models.types import ExactText
from app.models.payload_collection import PayloadActor


class PayloadSource(str, enum.Enum):
    """
    Where an item came from.

    MANUAL items were typed, CLIPBOARD items pasted, IMPORT items read from
    a file (`source_ref` is the file name), and FLOW items selected in a
    captured message (`source_flow_id`, `source_part`).
    """

    MANUAL    = 'manual'
    CLIPBOARD = 'clipboard'
    IMPORT    = 'import'
    FLOW      = 'flow'


class PayloadItem(BaseModel):
    """
    One value of a payload collection.

    Items are rows ordered by `position`, a sparse integer key: appends
    take the last key plus a gap, and an insertion between two items uses
    the space between their keys, shifting the tail only when that space
    is exhausted. The value is stored exactly as given; `size` is its
    length in UTF-8 bytes. Flow provenance is a plain reference, not a
    foreign key, so it survives clearing the history it came from.
    """

    __tablename__ = 'payload_items'

    collection_id = Column(Integer, ForeignKey('payload_collections.id', ondelete='CASCADE'), nullable=False)
    position = Column(BigInteger, nullable=False)

    value = Column(ExactText, nullable=False)
    size = Column(Integer, nullable=False, default=0)

    source = Column(SaEnum(PayloadSource), nullable=False, default=PayloadSource.MANUAL)
    source_ref = Column(String(255), nullable=True)
    source_flow_id = Column(Integer, nullable=True)
    source_part = Column(String(32), nullable=True)
    actor = Column(SaEnum(PayloadActor), nullable=False, default=PayloadActor.USER)

    __table_args__ = (
        Index('ix_payload_item_collection_position', 'collection_id', 'position', 'id'),
    )

    def __repr__(self) -> str:
        """
        Text representation of an item.
        """

        return f'<PayloadItem {self.id} of {self.collection_id} at {self.position}>'
