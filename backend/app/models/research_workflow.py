"""
Governed workflows of a workspace (`docs/guides/workflows.md`).

A workflow keeps its current definition and every earlier one as a
numbered version; a run records the version it ran, how it was
started, the state of each step (status, attempts, outputs, error) and a
structured log. `trigger_key` makes a scheduled slot or an event start a
run once, however often it is delivered.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, false, true

from app.database import Base


class ResearchWorkflow(Base):
    __tablename__ = 'research_workflows'

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    version = Column(Integer, nullable=False, default=1, server_default='1')
    steps = Column(JSON, nullable=False)
    triggers = Column(JSON, nullable=False)
    template = Column(String(60), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class WorkflowVersion(Base):
    __tablename__ = 'workflow_versions'

    id = Column(Integer, primary_key=True)
    workflow_id = Column(Integer, ForeignKey('research_workflows.id', ondelete='CASCADE'), nullable=False)
    version = Column(Integer, nullable=False)
    steps = Column(JSON, nullable=False)
    triggers = Column(JSON, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (UniqueConstraint('workflow_id', 'version', name='uq_workflow_version'),)


class WorkflowRun(Base):
    __tablename__ = 'workflow_runs'

    id = Column(Integer, primary_key=True)
    workflow_id = Column(Integer, ForeignKey('research_workflows.id', ondelete='CASCADE'), nullable=False)
    version = Column(Integer, nullable=False)
    trigger = Column(String(16), nullable=False)
    trigger_key = Column(String(200), nullable=True)
    dry_run = Column(Boolean, nullable=False, default=False, server_default=false())
    status = Column(String(20), nullable=False, default='queued', server_default='queued')
    state = Column(JSON, nullable=False)
    log = Column(JSON, nullable=False)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint('workflow_id', 'trigger_key', name='uq_workflow_run_trigger'),
        Index('ix_workflow_run_workflow', 'workflow_id', 'id'),
    )
