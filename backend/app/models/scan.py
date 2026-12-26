import enum

from datetime import datetime, timezone
from typing import Dict, FrozenSet

from sqlalchemy import (
    Column,
    String,
    Integer,
    ForeignKey,
    DateTime,
    JSON,
    Text,
    Enum as SaEnum,
    Index
)

from sqlalchemy.orm import relationship, backref

from app.core.exceptions import InvalidStateError
from app.core.scan_coverage import scan_coverage
from app.models.base import BaseModel


class ScanType(str, enum.Enum):
    """
    Enumeration of scan operation types.
    """

    SUBDOMAIN_ENUM       = 'subdomain_enumeration'
    JAVASCRIPT_ANALYSIS  = 'javascript_analysis'
    SERVICE_DETECTION    = 'service_detection'
    DNS_RESOLUTION       = 'dns_resolution'
    PORT_SCAN            = 'port_scan'
    WEB_CRAWL            = 'web_crawl'
    TECHNOLOGY_DETECTION = 'technology_detection'
    SSL_ANALYSIS         = 'ssl_analysis'
    VULNERABILITY_SCAN   = 'vulnerability_scan'
    CUSTOM_SIGNATURE     = 'custom_signature'
    FULL_RECON           = 'full_recon'


class ScanStatus(str, enum.Enum):
    """
    Enumeration of scan execution status.

    A running scan can be paused: it keeps its worker and stops before its
    next request until it is resumed (back to running) or cancelled. A
    pause lives in memory; when Phantom stops, a paused scan is failed as
    interrupted like a running one, by the runner's recovery on startup.
    """

    QUEUED    = 'queued'
    RUNNING   = 'running'
    PAUSED    = 'paused'
    COMPLETED = 'completed'
    CANCELLED = 'cancelled'
    FAILED    = 'failed'


ACTIVE_STATUSES: FrozenSet[ScanStatus] = frozenset({
    ScanStatus.QUEUED,
    ScanStatus.RUNNING,
    ScanStatus.PAUSED,
})

TERMINAL_STATUSES: FrozenSet[ScanStatus] = frozenset({
    ScanStatus.COMPLETED,
    ScanStatus.CANCELLED,
    ScanStatus.FAILED,
})

TRANSITIONS: Dict[ScanStatus, FrozenSet[ScanStatus]] = {
    ScanStatus.QUEUED:  frozenset({ScanStatus.RUNNING, ScanStatus.CANCELLED, ScanStatus.FAILED}),
    ScanStatus.RUNNING: frozenset({ScanStatus.PAUSED, ScanStatus.COMPLETED, ScanStatus.CANCELLED, ScanStatus.FAILED}),
    ScanStatus.PAUSED:  frozenset({ScanStatus.RUNNING, ScanStatus.COMPLETED, ScanStatus.CANCELLED, ScanStatus.FAILED}),
}


def _utcnow() -> datetime:
    """
    Current UTC time as an aware datetime.

    Returns:
        Timezone-aware datetime in UTC.
    """

    return datetime.now(timezone.utc)


class Scan(BaseModel):
    """
    One execution of an engine pipeline against a target.

    The lifecycle is an explicit state machine (see TRANSITIONS):
    queued -> running <-> paused -> completed | failed | cancelled. Any
    other transition raises InvalidStateError, so the stored status always
    reflects reality.
    """

    __tablename__ = 'scans'

    target_id = Column(Integer, ForeignKey('targets.id', ondelete='CASCADE'), nullable=False, index=True)
    target = relationship('Target', backref=backref('scans', cascade='all, delete-orphan'))

    module_id = Column(Integer, ForeignKey('modules.id', ondelete='SET NULL'), nullable=True)
    environment_id = Column(Integer, ForeignKey('execution_environments.id', ondelete='SET NULL'), nullable=True)
    module = relationship('Module', backref='scans')

    scan_type = Column(SaEnum(ScanType), nullable=False)
    status = Column(SaEnum(ScanStatus), default=ScanStatus.QUEUED, nullable=False)

    config = Column(JSON, default=lambda: {})
    result_summary = Column(JSON, default=lambda: {})
    error_message = Column(Text, nullable=True)

    assets_discovered = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)

    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Integer, nullable=True)
    triggered_by = Column(String(50), default='manual')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        Index('ix_scan_target_status', 'target_id', 'status'),
        Index('ix_scan_module_type', 'module_id', 'scan_type'),
        {'sqlite_autoincrement': True},
    )

    def __repr__(self) -> str:
        """
        Text representation of Scan.
        """

        return f'<Scan {self.scan_type} - {self.status}>'

    def coverage(self) -> dict | None:
        return scan_coverage(self.status.value, self.config or {}, self.result_summary or {}, self.findings_count or 0)

    @property
    def is_active(self) -> bool:
        """
        Whether the scan is queued, running or paused.

        Returns:
            True for non-terminal statuses.
        """

        return self.status in ACTIVE_STATUSES

    def _transition(self, new_status: ScanStatus) -> None:
        """
        Move to a new status if the state machine allows it.

        Args:
            new_status: Target status.

        Raises:
            InvalidStateError: If the transition is not allowed.
        """

        allowed = TRANSITIONS.get(self.status, frozenset())

        if new_status not in allowed:
            raise InvalidStateError(
                f'Scan cannot go from {self.status.value} to {new_status.value}'
            )

        self.status = new_status

    def _finish(self, status: ScanStatus) -> None:
        """
        Enter a terminal status and record timing.

        Args:
            status: Terminal status to enter.
        """

        self._transition(status)
        self.completed_at = _utcnow()

        if self.started_at:
            started = self.started_at

            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)

            self.duration_seconds = int((self.completed_at - started).total_seconds())

    def start(self) -> None:
        """
        Mark the scan as running.
        """

        self._transition(ScanStatus.RUNNING)
        self.started_at = _utcnow()

    def pause(self) -> None:
        """
        Mark a running scan as paused.
        """

        self._transition(ScanStatus.PAUSED)

    def resume(self) -> None:
        """
        Mark a paused scan as running again.
        """

        self._transition(ScanStatus.RUNNING)

    def complete(self) -> None:
        """
        Mark the scan as completed.
        """

        self._finish(ScanStatus.COMPLETED)

    def cancel(self) -> None:
        """
        Mark the scan as cancelled.
        """

        self._finish(ScanStatus.CANCELLED)

    def fail(self, error: str) -> None:
        """
        Mark the scan as failed.

        Args:
            error: Human readable failure reason.
        """

        self._finish(ScanStatus.FAILED)
        self.error_message = error
