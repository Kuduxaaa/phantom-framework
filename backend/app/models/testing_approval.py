"""
A request by an agent to start active testing, waiting for the user
(`docs/guides/agent-approvals.md`).

When approvals are on, an agent that starts a scan or an Intruder attack
is refused with `approval_required` and a request is kept here. The user
approves or denies it; an approval lets that agent start that operation
against that host in that vault once, within `USE_WITHIN` of approving.
"""

from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String, func

from app.database import Base


class TestingApproval(Base):
    __tablename__ = 'testing_approvals'

    id = Column(Integer, primary_key=True)
    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    operation = Column(String(16), nullable=False)
    host = Column(String(255), nullable=False)
    detail = Column(String(300), nullable=True)
    token_id = Column(Integer, nullable=True)
    agent_id = Column(Integer, nullable=True)
    agent_label = Column(String(120), nullable=True)
    status = Column(String(12), nullable=False, default='pending', server_default='pending')
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    decided_at = Column(DateTime(timezone=True), nullable=True)
    used_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_testing_approval_match', 'vault_id', 'operation', 'host', 'status'),
    )
