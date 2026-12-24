"""
Comparisons of two flows (`docs/guides/comparer.md`).

A comparison belongs to a workspace (ON DELETE CASCADE). Its two flows are
referenced by id only, like note references: no foreign key, so
deleting or pruning history never touches a comparison. Each side also
keeps a small reference of what it pointed at (method, host, path,
status, sizes and capture time), so a side whose flow is gone still
reads as what it was, flagged missing, and a reused id is not mistaken
for the original flow.

Each workspace has at most one working comparison (`saved` false): the one
the interface fills while the user picks flows. Saved comparisons have a
title and are listed; they can be pinned and carry a note.
"""

from sqlalchemy import Boolean, Column, Index, Integer, JSON, String, Text, false

from app.models.base import BaseModel


class Comparison(BaseModel):
    """
    Two flows compared and how they are compared.

    `options` holds the part compared (request or response), the view
    (split, unified or bytes), body-only, JSON formatting, whitespace,
    folding and the ignored header names. `left_ref` and `right_ref` are
    the references taken when a flow was placed, or None for an empty
    side.
    """

    __tablename__ = 'comparisons'

    title = Column(String(200), nullable=True)
    saved = Column(Boolean, default=False, server_default=false(), nullable=False)
    pinned = Column(Boolean, default=False, server_default=false(), nullable=False)

    left_flow_id = Column(Integer, nullable=True)
    right_flow_id = Column(Integer, nullable=True)
    left_ref = Column(JSON, nullable=True)
    right_ref = Column(JSON, nullable=True)

    options = Column(JSON, nullable=False, default=lambda: {})
    note = Column(Text, nullable=True)
    actor = Column(String(8), default='user', server_default='user', nullable=False)

    __table_args__ = (
        Index('ix_comparison_order', 'saved', 'pinned', 'updated_at'),
    )
