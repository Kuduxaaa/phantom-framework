import enum
import uuid

from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Enum as SaEnum,
    Index,
    Integer,
    JSON,
    String,
    Text,
)

from app.models.base import BaseModel


class PayloadActor(str, enum.Enum):
    """
    Who created a collection or an item: the user (interface, REST) or an
    agent (MCP).
    """

    USER  = 'user'
    AGENT = 'agent'


class CollectionOrigin(str, enum.Enum):
    """
    How a collection came to exist.

    MANUAL collections were created empty; DUPLICATE collections are a copy
    of another collection, named by `source_ref`.
    """

    MANUAL    = 'manual'
    DUPLICATE = 'duplicate'


def new_uid() -> str:
    """
    A stable, globally unique collection identifier.

    Returns:
        32 hexadecimal characters.
    """

    return uuid.uuid4().hex


class PayloadCollection(BaseModel):
    """
    A named, ordered list of payload values.

    `item_count` and `total_bytes` are kept by the
    service in the same transaction as every item change, so listings
    never count rows. `tags` is a plain string list until the shared Tag
    model of the research annotations lands (`docs/guides/payloads.md`).

    A built-in collection (`builtin_key` set) is a starter list
    shipped with Phantom and synced from its file at startup, the way
    built-in signatures and skills are. It is read-only: its items and
    metadata cannot be changed or deleted, only hidden (archived) or
    copied ("Make a copy"). `builtin_checksum` is the content hash the
    seeder stores, so an unchanged file re-syncs nothing.
    """

    __tablename__ = 'payload_collections'

    uid = Column(String(32), nullable=False, unique=True, default=new_uid)

    name = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    category = Column(String(48), nullable=True, index=True)
    tags = Column(JSON, nullable=False, default=lambda: [])

    origin = Column(SaEnum(CollectionOrigin), nullable=False, default=CollectionOrigin.MANUAL)
    source_ref = Column(String(255), nullable=True)
    actor = Column(SaEnum(PayloadActor), nullable=False, default=PayloadActor.USER)

    builtin_key = Column(String(64), nullable=True)
    builtin_checksum = Column(String(64), nullable=True)

    item_count = Column(Integer, nullable=False, default=0, server_default='0')
    total_bytes = Column(BigInteger, nullable=False, default=0, server_default='0')
    archived_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_payload_collection_name', 'name'),
        Index('uq_payload_collection_builtin_key', 'builtin_key', unique=True),
    )

    def __repr__(self) -> str:
        """
        Text representation of a collection.
        """

        owner = 'global'

        return f'<PayloadCollection {self.name} ({owner}, {self.item_count} items)>'
