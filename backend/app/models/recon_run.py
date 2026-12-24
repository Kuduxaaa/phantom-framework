"""
Recon runs (`docs/guides/recon.md`): one host looked at once, step by
step, with everything learned about it.
"""

import enum

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, true

from app.models.base import BaseModel


class ReconStatus(str, enum.Enum):
    """
    Lifecycle of a run: `running`, then `completed`, `cancelled` by the
    user, `stopped` (the emergency stop or a restart) or `failed`.
    """

    RUNNING   = 'running'
    COMPLETED = 'completed'
    CANCELLED = 'cancelled'
    STOPPED   = 'stopped'
    FAILED    = 'failed'


class ReconRun(BaseModel):
    """
    One run.

    Attributes:
        host: Canonical host.
        port: Port the user named besides the common ones.
        active: Whether requests were sent to the host itself.
        steps: `[{name, active, state, note}]` in order; state is
            `waiting`, `running`, `done`, `skipped`, `failed` or `stopped`.
        result: What each finished step learned, by step name.
        checks: Every conclusion (`app.core.recon.checks.Check`) with the
            finding recorded from it.
    """

    __tablename__ = 'recon_runs'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=True)
    active = Column(Boolean, nullable=False, default=True, server_default=true())
    status = Column(String(16), nullable=False, default=ReconStatus.RUNNING.value, server_default=ReconStatus.RUNNING.value)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    steps = Column(JSON, nullable=False, default=lambda: [])
    result = Column(JSON, nullable=False, default=lambda: {})
    checks = Column(JSON, nullable=False, default=lambda: [])
    error = Column(Text, nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_recon_run_vault', 'vault_id', 'id'),
    )
