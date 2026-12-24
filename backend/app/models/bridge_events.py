"""
The Bridge event log and the persisted workspace context.

`agent_events` is the durable, ordered record of every Bridge change,
written in the transaction of the change itself. Its id is the resume
cursor of the event stream (AUTOINCREMENT, so ids are never reused after
retention deletes the oldest rows). Workspace, conversation and agent are
plain ids: they decide who may read an event, and the log keeps its order
when rows they name are deleted.

`workspace_contexts` keeps the last context the interface published per
workspace (references and light summaries only), so a reconnect or a restart
restores what the user was looking at.
"""

from sqlalchemy import Column, DateTime, Index, Integer, JSON, String, func

from app.database import Base
from app.models.base import BaseModel


class AgentEvent(Base):
    """
    One stored Bridge event.
    """

    __tablename__ = 'agent_events'

    id = Column(Integer, primary_key=True)
    conversation_id = Column(Integer, nullable=True)
    agent_id = Column(Integer, nullable=True)

    type = Column(String(32), nullable=False)
    payload = Column(JSON, nullable=False, default=lambda: {})
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (
        Index('ix_agent_events_agent', 'agent_id', 'id'),
        Index('ix_agent_events_time', 'created_at'),
        {'sqlite_autoincrement': True},
    )


class WorkspaceContextRecord(BaseModel):
    """
    The last workspace context.
    """

    __tablename__ = 'workspace_contexts'
    window = Column(String(64), nullable=False)
    version = Column(Integer, nullable=False, default=0)
    context = Column(JSON, nullable=False, default=lambda: {})
    published_at = Column(DateTime(timezone=True), nullable=True)
