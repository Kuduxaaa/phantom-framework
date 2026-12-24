"""
What the researcher keeps around bug bounty programs, besides what the
platform says (`docs/guides/programs.md`): the policy text as it was at
each fetch, saved views of the program directory, the record of reads
from the platform, and report drafts prepared for it.
"""

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, false, func

from app.database import Base


class BountyPolicySnapshot(Base):
    """
    A program's policy text as fetched, kept each time it changed.

    Attributes:
        program_id: The program.
        text: The policy as the platform gave it (Markdown).
        checksum: SHA-256 of the text, to tell changes apart.
        fetched_at: When this version was fetched.
    """

    __tablename__ = 'bounty_policy_snapshots'

    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey('bounty_programs.id', ondelete='CASCADE'), nullable=False)
    text = Column(Text, nullable=False)
    checksum = Column(String(64), nullable=False)
    fetched_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_bounty_policy_program', 'program_id', 'id'),
    )


class BountyProgramView(Base):
    """
    A saved view of the program directory: its filters, sort and search
    under a name; pinned views come first.

    Attributes:
        name: Unique name.
        query: The directory query (`ProgramViewQuery`).
        pinned: Shown first.
    """

    __tablename__ = 'bounty_program_views'

    id = Column(Integer, primary_key=True)
    name = Column(String(64), nullable=False, unique=True)
    query = Column(JSON, nullable=False, default=dict)
    pinned = Column(Boolean, nullable=False, default=False, server_default=false())
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class BountySyncRun(Base):
    """
    One read from a platform: a program sync, a scope refresh or a report
    sync, with how it ended.

    Attributes:
        account_id: The account it read with.
        kind: programs, scope or reports.
        program_id: The program, for a scope refresh.
        trigger: user or schedule.
        outcome: ok, partial (some pages failed; nothing was marked
            unlisted) or failed.
        counts: What it found, such as `{added, updated, unlisted}`.
        error_code: The provider's error code when it did not end ok.
        error: The error message.
        drift: Values the platform sent that Phantom does not know yet
            (`state=…`), a sign its API changed.
    """

    __tablename__ = 'bounty_sync_runs'

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey('bounty_accounts.id', ondelete='CASCADE'), nullable=False)
    kind = Column(String(16), nullable=False)
    program_id = Column(Integer, ForeignKey('bounty_programs.id', ondelete='SET NULL'), nullable=True)
    trigger = Column(String(16), nullable=False, default='user', server_default='user')
    outcome = Column(String(16), nullable=False)
    counts = Column(JSON, nullable=False, default=dict)
    error_code = Column(String(32), nullable=True)
    error = Column(String(500), nullable=True)
    drift = Column(JSON, nullable=False, default=list)
    started_at = Column(DateTime(timezone=True), nullable=False)
    finished_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_bounty_sync_run_account', 'account_id', 'id'),
    )


class ReportDraft(Base):
    """
    A report about one finding, prepared here for a platform and handed
    off by the user; Phantom never sends it.

    Attributes:
        finding_id: The finding it reports (one draft per finding).
        program_id: The program it is for, when the workspace has one.
        title, asset, weakness, severity, summary, steps, impact: The
            report's fields; `asset` is the affected URL or host.
        status: draft, or handed_off once the user says they submitted it
            on the platform themselves (that is not acceptance).
        handed_off_at: When the user said so.
    """

    __tablename__ = 'report_drafts'

    id = Column(Integer, primary_key=True)
    finding_id = Column(Integer, ForeignKey('findings.id', ondelete='CASCADE'), nullable=False, unique=True)
    program_id = Column(Integer, ForeignKey('bounty_programs.id', ondelete='SET NULL'), nullable=True)
    title = Column(String(300), nullable=False)
    asset = Column(String(2048), nullable=True)
    weakness = Column(String(120), nullable=True)
    severity = Column(String(16), nullable=True)
    summary = Column(Text, nullable=True)
    steps = Column(Text, nullable=True)
    impact = Column(Text, nullable=True)
    status = Column(String(16), nullable=False, default='draft', server_default='draft')
    handed_off_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=True, onupdate=func.now())
