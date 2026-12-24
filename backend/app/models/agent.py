"""
Agent identity: personal access tokens, the agents that use them and the
audit trail of what they did (`docs/agents/authentication.md`).

A token stores only its lookup and the keyed digest of its secret. Tokens
are revoked, never deleted, so audit rows keep
pointing at them. A token's `purpose` is `pat` (a personal access token
the user hands to a client) or `provider` (the internal token holding a
model provider's grants; it is never issued, cannot authenticate and
carries the provider's "allowed without asking" grants in `auto_approve`).

An agent is one client using one token, keyed by the client name it gave
in `initialize` (or by the token alone when it gave none). What the client
declared about itself is kept apart from what the token grants.

Audit rows record who did what, where and with what outcome, and the ids
of the objects involved; never arguments, content or credentials. The
workspace is a plain id so the trail survives a deleted workspace.
"""

from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint

from app.models.base import BaseModel


class AgentToken(BaseModel):
    """
    A local personal access token.
    """

    __tablename__ = 'agent_tokens'

    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)

    lookup = Column(String(12), nullable=False, unique=True, index=True)
    digest = Column(String(64), nullable=False)

    grants = Column(JSON, nullable=False, default=lambda: {})

    expires_at = Column(DateTime(timezone=True), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    last_used_ip = Column(String(64), nullable=True)

    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(32), nullable=True)
    rotated_from_id = Column(Integer, ForeignKey('agent_tokens.id', ondelete='SET NULL'), nullable=True)

    purpose = Column(String(12), nullable=False, default='pat', server_default='pat')
    auto_approve = Column(JSON, nullable=False, default=lambda: [], server_default='[]')


class Agent(BaseModel):
    """
    One client connected with one token.
    """

    __tablename__ = 'agents'

    public_id = Column(String(24), nullable=False, unique=True)
    token_id = Column(Integer, ForeignKey('agent_tokens.id', ondelete='CASCADE'), nullable=False)
    client_key = Column(String(160), nullable=False, default='', server_default='')

    display_name = Column(String(120), nullable=False)
    implementation = Column(String(160), nullable=True)
    implementation_version = Column(String(64), nullable=True)
    connection_type = Column(String(16), nullable=False, default='mcp', server_default='mcp')
    protocol_version = Column(String(32), nullable=True)
    declared_capabilities = Column(JSON, nullable=False, default=lambda: {})

    status = Column(String(16), nullable=False, default='disconnected', server_default='disconnected')
    first_seen_at = Column(DateTime(timezone=True), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    last_ip = Column(String(64), nullable=True)
    disconnected_at = Column(DateTime(timezone=True), nullable=True)
    consecutive_failures = Column(Integer, nullable=False, default=0, server_default='0')

    __table_args__ = (
        UniqueConstraint('token_id', 'client_key', name='uq_agent_token_client'),
    )


class AgentAudit(BaseModel):
    """
    One audited operation of an agent, the development mode or the user
    managing connections.
    """

    __tablename__ = 'agent_audit'

    actor = Column(String(8), nullable=False)
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    token_id = Column(Integer, ForeignKey('agent_tokens.id', ondelete='SET NULL'), nullable=True)

    transport = Column(String(16), nullable=False, default='mcp', server_default='mcp')
    operation = Column(String(64), nullable=False)
    resource = Column(String(24), nullable=True)
    action = Column(String(16), nullable=True)
    outcome = Column(String(8), nullable=False)
    error_code = Column(String(48), nullable=True)
    object_refs = Column(JSON, nullable=True)

    __table_args__ = (
        Index('ix_agent_audit_time', 'created_at', 'id'),
        Index('ix_agent_audit_agent', 'agent_id', 'id'),
    )
