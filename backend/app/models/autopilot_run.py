"""
Autopilot runs (`docs/guides/autopilot.md`): one whole assessment of a
target carried out on its own, from a goal to a report.

A run drives an ordinary scan (with its research stage, unattended) and,
once it finishes, gathers its findings into a report. It never widens
scope or permissions on its own, and the scope, the engagement rules and
the emergency stop apply to every request the scan underneath it sends,
exactly as for a scan started by hand.
"""

import enum

from sqlalchemy import Boolean, Column, ForeignKey, DateTime, Integer, JSON, String, Text, false, true
from sqlalchemy.orm import relationship, backref

from app.models.base import BaseModel


class AutopilotStatus(str, enum.Enum):
    """
    Lifecycle of a run: `running`, then `paused` (its scan is paused),
    `completed`, `stopped` (the user, the scan being cancelled elsewhere,
    the emergency stop, or a restart) or `failed` (the scan failed, or
    building the report did).
    """

    RUNNING   = 'running'
    PAUSED    = 'paused'
    COMPLETED = 'completed'
    STOPPED   = 'stopped'
    FAILED    = 'failed'


ACTIVE_AUTOPILOT_STATUSES = (AutopilotStatus.RUNNING, AutopilotStatus.PAUSED)


class AutopilotStage(str, enum.Enum):
    """
    Where a run is: `scan` (mapping and testing, inside the scan it
    drives), `verify` (sorting what it found into proven and still
    tentative), `report` (writing the report) or `done`.
    """

    SCAN    = 'scan'
    VERIFY  = 'verify'
    REPORT  = 'report'
    DONE    = 'done'


class AutopilotRun(BaseModel):
    """
    One run.

    Attributes:
        target_id: The target it assesses.
        scan_id: The scan it drives, once queued.
        report_id: The report it wrote, once there is one.
        goal: What the user asked it to focus on, in their own words; told
            to the scan's research as soon as that stage is reachable.
        status: Lifecycle status.
        stage: Current stage.
        actor: Who started it, `user` or `agent`.
        agent_id: The agent that started it, if one did.
        unattended: Whether its research approves its own data-changing
            test requests on its own (the default) or waits for a yes in
            the scan's Research tab, same as a hand-started scan.
        goal_applied: Whether the goal reached the research stage before
            the scan finished.
        timeline: `[{ts, stage, message}]`, oldest first: what the run did
            and decided, for a user watching it live.
        summary: Once verified: `{findings_total, findings_proven,
            findings_tentative, checks_skipped}`.
        error: Why it stopped or failed, for the user.
        started_at, finished_at: When it began and ended.
    """

    __tablename__ = 'autopilot_runs'

    target_id = Column(Integer, ForeignKey('targets.id', ondelete='CASCADE'), nullable=False, index=True)
    target = relationship('Target', backref=backref('autopilot_runs', cascade='all, delete-orphan'))

    scan_id = Column(Integer, ForeignKey('scans.id', ondelete='SET NULL'), nullable=True, index=True)
    report_id = Column(Integer, ForeignKey('reports.id', ondelete='SET NULL'), nullable=True)

    goal = Column(Text, nullable=True)
    status = Column(String(16), nullable=False, default=AutopilotStatus.RUNNING.value, server_default=AutopilotStatus.RUNNING.value, index=True)
    stage = Column(String(16), nullable=False, default=AutopilotStage.SCAN.value, server_default=AutopilotStage.SCAN.value)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    unattended = Column(Boolean, nullable=False, default=True, server_default=true())
    goal_applied = Column(Boolean, nullable=False, default=False, server_default=false())

    timeline = Column(JSON, nullable=False, default=lambda: [])
    summary = Column(JSON, nullable=False, default=lambda: {})
    error = Column(Text, nullable=True)

    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
