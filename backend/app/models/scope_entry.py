"""
Typed scope entries of a workspace (`app.core.scope_entries`).

One row per line of a program's scope, as written, with its kind, effect,
bounty eligibility, source, the provider's wording and optional dates.
`workspace.scope_rules` holds the scope in effect, recomputed from these
rows whenever they change or a date passes.
"""

from sqlalchemy import Column, Date, DateTime, Index, Integer, String, func

from app.database import Base


class ScopeEntryRecord(Base):
    """
    One scope entry.
    """

    __tablename__ = 'scope_entries'

    id = Column(Integer, primary_key=True)
    value = Column(String(2048), nullable=False)
    kind = Column(String(16), nullable=False)
    effect = Column(String(8), nullable=False)
    eligibility = Column(String(16), nullable=False, default='unknown', server_default='unknown')
    source = Column(String(48), nullable=False, default='manual', server_default='manual')
    note = Column(String(1000), nullable=True)
    starts_on = Column(Date, nullable=True)
    ends_on = Column(Date, nullable=True)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    __table_args__ = (
        Index('ix_scope_entries_effect', 'effect'),
    )
