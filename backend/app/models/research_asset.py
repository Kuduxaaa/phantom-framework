"""
Assets and their observations (`docs/guides/assets.md`).

An asset is a typed research object of a workspace, identified by its type
and canonical key (`app.core.assets.keys`); the pair is unique per
workspace, so every ingestion deduplicates on it. Review (`discovered`,
`accepted`, `ignored`) is the researcher's decision and is separate
from `scope`, which the backend computes from the workspace's rules. Neither
starts any testing.

Every piece of evidence that shows an asset is an observation with its
source kind and id. Observation rows are bounded per asset and source
kind; `observation_count` and `sources` keep counting past the bound.

Types, states and sources are stored as plain strings, so no database
enum types exist. The earlier target-scoped `assets` table is retired
(`migrations/env.py`): this table supersedes it and the migration
copied its rows.
"""

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, true

from app.models.base import BaseModel


class ResearchAsset(BaseModel):
    """
    One asset of a workspace.

    `attributes` holds type-specific facts (a service's port and
    protocol, an endpoint's method, path template and parameter names, a
    technology's versions); `sources` summarises observations per source
    kind as `{kind: {count, confidence, last_seen}}`; `custom_fields` is
    the researcher's own bounded key/value text. `ownership` is whether
    the owner was verified (`unverified`, `verified`, `disputed`,
    `not_owned`), with how (`ownership_method`), a note and when; only
    the user sets it.
    """

    __tablename__ = 'research_assets'

    asset_type = Column(String(16), nullable=False)
    key = Column(String(512), nullable=False)
    value = Column(Text, nullable=False)
    host = Column(String(255), nullable=True)

    review = Column(String(12), nullable=False, default='discovered', server_default='discovered')
    scope = Column(String(8), nullable=False, default='unknown', server_default='unknown')
    active = Column(Boolean, nullable=False, default=True, server_default=true())

    first_seen_at = Column(DateTime(timezone=True), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    observation_count = Column(Integer, nullable=False, default=0, server_default='0')
    confidence = Column(Float, nullable=False, default=0.0, server_default='0')
    sources = Column(JSON, nullable=False, default=lambda: {})
    attributes = Column(JSON, nullable=False, default=lambda: {})
    custom_fields = Column(JSON, nullable=False, default=lambda: {})

    origin = Column(String(16), nullable=False)
    actor = Column(String(8), nullable=False, default='system', server_default='system')

    ownership = Column(String(12), nullable=False, default='unverified', server_default='unverified')
    ownership_method = Column(String(16), nullable=True)
    ownership_note = Column(String(300), nullable=True)
    ownership_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint('asset_type', 'key', name='uq_research_asset_key'),
        Index('ix_research_asset_seen', 'last_seen_at', 'id'),
        Index('ix_research_asset_review', 'review', 'asset_type'),
        Index('ix_research_asset_host', 'host'),
    )

    def __repr__(self) -> str:
        """
        Text representation of an asset.
        """

        return f'<ResearchAsset {self.asset_type} {self.key[:60]}>'


class AssetObservation(BaseModel):
    """
    One piece of evidence that showed an asset.

    `source_ref` is the source record's id as text (a flow, scan, finding
    or target id, an import batch, `manual`), unique per asset and source
    kind, so re-reading the same record never adds a second row. Source
    records are referenced by id only, like note references: deleting a
    flow leaves its observation, which reads as gone.
    """

    __tablename__ = 'asset_observations'

    asset_id = Column(Integer, ForeignKey('research_assets.id', ondelete='CASCADE'), nullable=False)

    source_kind = Column(String(16), nullable=False)
    source_ref = Column(String(64), nullable=False)
    source_id = Column(Integer, nullable=True)

    observed_at = Column(DateTime(timezone=True), nullable=False)
    confidence = Column(Float, nullable=False, default=1.0)
    details = Column(JSON, nullable=False, default=lambda: {})

    __table_args__ = (
        UniqueConstraint('asset_id', 'source_kind', 'source_ref', name='uq_asset_observation_source'),
        Index('ix_asset_observation_time', 'asset_id', 'observed_at', 'id'),
        Index('ix_asset_observation_origin', 'source_kind', 'source_id'),
    )
