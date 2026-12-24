"""
Saved asset graph views (`docs/guides/assets.md`, "Saved views and
snapshots"): a name and what the graph showed (filters, focus, depth,
findings and targets, layout, search). Applying a view reads
the graph again; nothing about the graph itself is stored.
"""

from sqlalchemy import JSON, Column, DateTime, Integer, String, UniqueConstraint, func

from app.database import Base


class AssetGraphView(Base):
    __tablename__ = 'asset_graph_views'

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    state = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint('name', name='uq_asset_graph_view_name'),
    )
