"""
Bug bounty accounts, programs and scope snapshots
(`docs/guides/programs.md`).

An account holds a researcher's API credentials for one provider, the
token encrypted with the configuration key. Programs are what the
account can see, with the provider's identifiers, link, states and raw
fields as fetched. A scope snapshot is the program's structured scope at
one fetch, never edited, with its checksum and the difference from the
snapshot before it. At most one program is in use: its scope is the workspace's.
"""

from sqlalchemy import Float, JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false, func, true

from app.database import Base


class BountyAccount(Base):
    __tablename__ = 'bounty_accounts'

    id = Column(Integer, primary_key=True)
    provider = Column(String(24), nullable=False)
    label = Column(String(80), nullable=False)
    username = Column(String(120), nullable=False)
    secret = Column(Text, nullable=False)
    status = Column(String(16), nullable=False, default='unknown', server_default='unknown')
    status_message = Column(String(300), nullable=True)
    checked_at = Column(DateTime(timezone=True), nullable=True)
    synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class BountyProgram(Base):
    __tablename__ = 'bounty_programs'

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey('bounty_accounts.id', ondelete='CASCADE'), nullable=False)
    provider = Column(String(24), nullable=False)
    provider_id = Column(String(64), nullable=False)
    handle = Column(String(120), nullable=False)
    name = Column(String(200), nullable=False)
    url = Column(String(500), nullable=False)
    visibility = Column(String(12), nullable=False, default='unknown', server_default='unknown')
    submissions = Column(String(12), nullable=False, default='unknown', server_default='unknown')
    offers_bounties = Column(Boolean, nullable=True)
    currency = Column(String(8), nullable=True)
    policy = Column(Text, nullable=True)
    raw = Column(JSON, nullable=False, default=dict)
    listed = Column(Boolean, nullable=False, default=True, server_default=true())
    watched = Column(Boolean, nullable=False, default=False, server_default=false())
    in_use = Column(Boolean, nullable=False, default=False, server_default=false())
    fetched_at = Column(DateTime(timezone=True), nullable=True)
    scope_fetched_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    triage_active = Column(Boolean, nullable=True)
    fast_payments = Column(Boolean, nullable=True)
    safe_harbor = Column(Boolean, nullable=True)
    open_scope = Column(Boolean, nullable=True)
    bounty_splitting = Column(Boolean, nullable=True)
    my_reports = Column(Integer, nullable=True)
    my_valid_reports = Column(Integer, nullable=True)
    my_earned = Column(Float, nullable=True)
    scope_count = Column(Integer, nullable=False, default=0, server_default='0')
    asset_types = Column(String(300), nullable=True)
    scope_changed_at = Column(DateTime(timezone=True), nullable=True)
    notes = Column(Text, nullable=True)
    weaknesses = Column(JSON, nullable=True)
    exclusions = Column(JSON, nullable=True)

    __table_args__ = (
        UniqueConstraint('account_id', 'handle', name='uq_bounty_program_handle'),
        Index('ix_bounty_program_name', 'name'),
    )


class BountyScopeSnapshot(Base):
    __tablename__ = 'bounty_scope_snapshots'

    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey('bounty_programs.id', ondelete='CASCADE'), nullable=False)
    items = Column(JSON, nullable=False, default=list)
    checksum = Column(String(64), nullable=False)
    diff = Column(JSON, nullable=True)
    widened = Column(Boolean, nullable=False, default=False, server_default=false())
    adopted_at = Column(DateTime(timezone=True), nullable=True)
    seen_at = Column(DateTime(timezone=True), nullable=True)
    fetched_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_bounty_snapshot_program', 'program_id', 'id'),
    )


class ExternalReport(Base):
    """
    One of the researcher's reports on a platform, as last synced: the
    platform's id, title, its own state value (kept as given), program,
    severity, link and raw fields.
    """

    __tablename__ = 'external_reports'

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey('bounty_accounts.id', ondelete='CASCADE'), nullable=False)
    provider = Column(String(24), nullable=False)
    provider_id = Column(String(64), nullable=False)
    title = Column(String(500), nullable=False)
    state = Column(String(48), nullable=False)
    url = Column(String(500), nullable=False)
    program_handle = Column(String(120), nullable=True)
    severity = Column(String(16), nullable=True)
    reported_at = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    raw = Column(JSON, nullable=False, default=dict)
    synced_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        UniqueConstraint('account_id', 'provider_id', name='uq_external_report'),
    )
