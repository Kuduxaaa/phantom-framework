"""
Relations between assets, asset history and the per-workspace sync state
(`docs/guides/assets.md`).

A relation is a typed, directed edge from an asset to another asset, a
finding or a target, unique per (source asset, relation, peer kind, peer
id). Asset peers carry a foreign key, so deleting an asset removes its
edges both ways; findings and targets are referenced by id only and
read as missing once gone (a sync drops such edges).
"""

from sqlalchemy import Column, DateTime, Float, ForeignKey, Index, Integer, JSON, String, UniqueConstraint

from app.models.base import BaseModel


class AssetRelation(BaseModel):
    """
    One edge with its provenance: the source kinds that showed it
    (`sources`, `{kind: count}`), confidence, first and last seen, and
    small facts such as the version of a technology a host uses.
    """

    __tablename__ = 'asset_relations'
    source_asset_id = Column(Integer, ForeignKey('research_assets.id', ondelete='CASCADE'), nullable=False)
    target_asset_id = Column(Integer, ForeignKey('research_assets.id', ondelete='CASCADE'), nullable=True)

    relation = Column(String(16), nullable=False)
    peer_kind = Column(String(8), nullable=False)
    peer_id = Column(Integer, nullable=False)

    origin = Column(String(16), nullable=False)
    sources = Column(JSON, nullable=False, default=lambda: {})
    confidence = Column(Float, nullable=False, default=1.0)
    observation_count = Column(Integer, nullable=False, default=0, server_default='0')
    first_seen_at = Column(DateTime(timezone=True), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False)
    details = Column(JSON, nullable=False, default=lambda: {})

    __table_args__ = (
        UniqueConstraint('source_asset_id', 'relation', 'peer_kind', 'peer_id', name='uq_asset_relation_edge'),
        Index('ix_asset_relation_peer', 'peer_kind', 'peer_id'),
        Index('ix_asset_relation_target', 'target_asset_id'),
    )


class AssetEvent(BaseModel):
    """
    One entry of an asset's change history: created, observed by a new
    source, changed (a technology version, an attribute), reviewed,
    scoped, edited, removed or restored. Bounded per asset; the oldest
    entries are dropped first.
    """

    __tablename__ = 'asset_events'

    asset_id = Column(Integer, ForeignKey('research_assets.id', ondelete='CASCADE'), nullable=False)

    kind = Column(String(12), nullable=False)
    actor = Column(String(8), nullable=False, default='system')
    details = Column(JSON, nullable=False, default=lambda: {})

    __table_args__ = (
        Index('ix_asset_event_asset', 'asset_id', 'id'),
    )


class AssetSyncState(BaseModel):
    """
    How far a workspace's inventory has read its research data: the highest
    flow id ingested (`flow_watermark`), when the last sync and rebuild
    ran, and the last sync's counts.
    """

    __tablename__ = 'asset_sync_states'

    flow_watermark = Column(Integer, nullable=False, default=0, server_default='0')
    synced_at = Column(DateTime(timezone=True), nullable=True)
    rebuilt_at = Column(DateTime(timezone=True), nullable=True)
    stats = Column(JSON, nullable=False, default=lambda: {})
