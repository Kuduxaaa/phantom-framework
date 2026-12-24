"""
Scheduled scans (`docs/guides/scans.md`, "Schedules"): a target, start
URL and configuration repeated every so many hours. Each run is created
like a new scan at the moment it is due, so scope, the engagement rules
and the emergency stop are checked then, never carried over. The last
run's scan and outcome are kept; a refused run is recorded and retried
at the next interval.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, func, true

from app.database import Base


class ScanSchedule(Base):
    __tablename__ = 'scan_schedules'

    id = Column(Integer, primary_key=True)
    target_id = Column(Integer, ForeignKey('targets.id', ondelete='CASCADE'), nullable=False)
    name = Column(String(120), nullable=False)
    url = Column(String(2048), nullable=True)
    config = Column(JSON, nullable=False, default=dict)
    every_hours = Column(Integer, nullable=False)
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    next_run_at = Column(DateTime(timezone=True), nullable=False)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    last_scan_id = Column(Integer, ForeignKey('scans.id', ondelete='SET NULL'), nullable=True)
    last_outcome = Column(String(16), nullable=True)
    last_message = Column(String(300), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_scan_schedule_due', 'enabled', 'next_run_at'),
    )
