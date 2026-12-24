"""
Request collections of a workspace (`docs/guides/collections.md`).

A collection is a named set of reusable request definitions: the raw
request, where it goes (scheme, host, port), how it is sent and a note.
Items are definitions, not sends: opening one creates a Repeater tab,
and saving a tab adds an item. Collections export to and import from
JSON.
"""

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, false, func, true

from app.database import Base


class RequestCollection(Base):
    """
    A named collection.
    """

    __tablename__ = 'request_collections'

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    description = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)


class RequestCollectionItem(Base):
    """
    One request definition in a collection.
    """

    __tablename__ = 'request_collection_items'

    id = Column(Integer, primary_key=True)
    collection_id = Column(Integer, ForeignKey('request_collections.id', ondelete='CASCADE'), nullable=False)
    position = Column(Integer, nullable=False, default=0)
    name = Column(String(255), nullable=False)
    raw = Column(Text, nullable=False, default='')
    scheme = Column(String(8), nullable=False, default='https')
    host = Column(String(255), nullable=True)
    port = Column(Integer, nullable=True)
    follow_redirects = Column(Boolean, nullable=False, default=False, server_default=false())
    timeout = Column(Integer, nullable=False, default=30, server_default='30')
    update_content_length = Column(Boolean, nullable=False, default=True, server_default=true())
    note = Column(Text, nullable=True)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    __table_args__ = (
        Index('ix_request_collection_items_collection', 'collection_id', 'position'),
    )
