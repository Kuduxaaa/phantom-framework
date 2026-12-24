"""
Agent Bridge tasks and approvals (`docs/agents/bridge-protocol.md`).

A task moves through the state machine in `app.core.bridge.tasks`. A claim
gives the agent a lease (`lease_id`, `lease_expires_at`); progress,
completion and failure must present it. An expired lease returns the task
to `queued` until `max_attempts`, then fails it. Sensitive tasks are never
resumed silently: a restart pauses them for a person.

An approval is a human decision on one operation of a task or
conversation; only the user decides, and pending approvals expire.
"""

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, false

from app.models.base import BaseModel


class AgentTask(BaseModel):
    """
    A persistent unit of work handed to an agent.
    """

    __tablename__ = 'agent_tasks'
    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='SET NULL'), nullable=True)

    requested_by_kind = Column(String(8), nullable=False)
    requested_by_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    assigned_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    action = Column(String(200), nullable=False)
    instructions = Column(Text, nullable=False, default='', server_default='')
    context_refs = Column(JSON, nullable=False, default=lambda: [])

    state = Column(String(20), nullable=False, default='queued', server_default='queued')
    state_reason = Column(String(48), nullable=True)
    progress = Column(JSON, nullable=True)
    result_text = Column(Text, nullable=True)
    result_refs = Column(JSON, nullable=False, default=lambda: [])
    error = Column(JSON, nullable=True)

    attempts = Column(Integer, nullable=False, default=0, server_default='0')
    max_attempts = Column(Integer, nullable=False, default=3, server_default='3')
    lease_id = Column(String(32), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    deadline_at = Column(DateTime(timezone=True), nullable=True)
    sensitive = Column(Boolean, nullable=False, default=False, server_default=false())

    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancel_requested_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_agent_tasks_agent', 'assigned_agent_id', 'state'),
        Index('ix_agent_tasks_lease', 'state', 'lease_expires_at'),
    )


class AgentApproval(BaseModel):
    """
    A human decision an agent asked for.
    """

    __tablename__ = 'agent_approvals'
    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=True)
    task_id = Column(Integer, ForeignKey('agent_tasks.id', ondelete='CASCADE'), nullable=True)
    message_id = Column(Integer, ForeignKey('agent_messages.id', ondelete='SET NULL'), nullable=True)
    requested_by_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    operation = Column(String(120), nullable=False)
    resources = Column(JSON, nullable=False, default=lambda: [])
    grant = Column(String(48), nullable=True)
    reason = Column(Text, nullable=True)

    state = Column(String(12), nullable=False, default='pending', server_default='pending')
    expires_at = Column(DateTime(timezone=True), nullable=False)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decided_by = Column(String(8), nullable=True)
    note = Column(Text, nullable=True)

    __table_args__ = (
        Index('ix_agent_approvals_state', 'state', 'expires_at'),
    )
