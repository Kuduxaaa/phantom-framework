"""
Access checks (`docs/guides/access-check.md`): captured requests sent
again as every saved account and signed out, and what each one got.

Checks belong to a vault and their rows to a check (ON DELETE CASCADE).
The exchanges themselves are ordinary requests of the HTTP history; a
row points at them by id only, like a comparison, so pruning history
never touches a check. Accounts are kept by name and role as they were,
never with their values.
"""

import enum

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, false

from app.models.base import BaseModel


class AccessStatus(str, enum.Enum):
    """
    Lifecycle of a check: `running`, then `completed`, `cancelled` by the
    user, `stopped` (the emergency stop, the engagement rules or a
    restart) or `failed`.
    """

    RUNNING   = 'running'
    COMPLETED = 'completed'
    CANCELLED = 'cancelled'
    STOPPED   = 'stopped'
    FAILED    = 'failed'


class AccessCheck(BaseModel):
    """
    One run over a set of requests.

    Attributes:
        previous_id: The check this one repeats, for what changed since.
        accounts: `[{key, profile_id, name, role, warning}]` as they were,
            signed out first.
        options: `{unsafe, rate, owner, trusted}`; `owner` is the account
            the requests were captured with when they do not show it, and
            `trusted` the accounts allowed to see everything.
        skipped: `{reason: count}` of requests left out.
        counts: `{state: count}` of its rows.
        total: Requests planned; `sent` counts those that were sent.
    """

    __tablename__ = 'access_checks'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    previous_id = Column(Integer, nullable=True)
    name = Column(String(200), nullable=False)
    status = Column(String(16), nullable=False, default=AccessStatus.RUNNING.value, server_default=AccessStatus.RUNNING.value)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    accounts = Column(JSON, nullable=False, default=lambda: [])
    options = Column(JSON, nullable=False, default=lambda: {})
    skipped = Column(JSON, nullable=False, default=lambda: {})
    counts = Column(JSON, nullable=False, default=lambda: {})
    total = Column(Integer, nullable=False, default=0, server_default='0')
    sent = Column(Integer, nullable=False, default=0, server_default='0')
    error = Column(Text, nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_access_check_vault', 'vault_id', 'id'),
    )


class AccessRow(BaseModel):
    """
    One request of a check.

    Attributes:
        flow_id: The captured request.
        baseline_flow_id: The request sent again as its owner, which the
            others are compared with; None when the captured answer is.
        request_key: Digest of method, address and body, to find the same
            request in the previous run.
        pattern: Path with ids replaced, what an expectation covers.
        owner: Key of the account it was captured with, if known.
        facts: What the owner's answer and the address say
            (`app.core.access.judge.RowFacts`).
        cells: `{account key: {verdict, reason, status, size, similarity,
            duration_ms, flow_id, error, was}}`.
        state: Meaning of the row (`app.core.access.judge`).
        note: Code of a remark on how it was compared.
        change: `fixed`, `new` or `still` since the previous run.
        finding_id: Finding recorded from it.
    """

    __tablename__ = 'access_rows'

    check_id = Column(Integer, ForeignKey('access_checks.id', ondelete='CASCADE'), nullable=False)
    position = Column(Integer, nullable=False)
    flow_id = Column(Integer, nullable=False)
    baseline_flow_id = Column(Integer, nullable=True)
    request_key = Column(String(64), nullable=False)
    method = Column(String(16), nullable=False)
    scheme = Column(String(8), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    path = Column(Text, nullable=False)
    query = Column(Text, nullable=True)
    pattern = Column(Text, nullable=False)
    status_code = Column(Integer, nullable=True)
    size = Column(Integer, nullable=True)
    owner = Column(String(24), nullable=True)
    facts = Column(JSON, nullable=False, default=lambda: {})
    cells = Column(JSON, nullable=False, default=lambda: {})
    comparable = Column(Boolean, nullable=False, default=False, server_default=false())
    state = Column(String(12), nullable=False, default='waiting', server_default='waiting')
    score = Column(Integer, nullable=False, default=0, server_default='0')
    note = Column(String(32), nullable=True)
    change = Column(String(8), nullable=True)
    finding_id = Column(Integer, nullable=True)

    __table_args__ = (
        Index('ix_access_row_check', 'check_id', 'position'),
    )


class AccessExpectation(BaseModel):
    """
    An address the user marked as fine for everybody: a method, a host
    and a path pattern. Checks stay quiet about it.
    """

    __tablename__ = 'access_expectations'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    method = Column(String(16), nullable=False)
    host = Column(String(255), nullable=False)
    pattern = Column(String(1024), nullable=False)

    __table_args__ = (
        UniqueConstraint('vault_id', 'method', 'host', 'pattern', name='uq_access_expectation'),
    )
