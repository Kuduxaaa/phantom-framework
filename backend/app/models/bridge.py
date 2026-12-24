"""
Agent Bridge conversations and messages (`docs/agents/bridge-protocol.md`).

A conversation belongs to one vault and has at most one counterpart: a
registry agent or a model provider (Phase D). Messages are ordered by a
per-conversation `seq` with no gaps: the conversation's `last_seq` is
incremented in the transaction that stores the message, and
`(conversation_id, seq)` is unique.

A message's sender is set by the server from the principal, never from
the request. `sender_key` (`user`, `agent:<id>`, `provider:<id>`,
`system`) makes the idempotency key unique per conversation and sender.

With a model provider (Phase D) the conversation also keeps the model
chosen for it and when the user confirmed what is shared with the
provider; a message's `share_sensitive` records that the user approved
sending its sensitive references. `team_run_id` marks the conversation of
one agent of a team (`docs/agents/team.md`); it is listed with its run.
`parent_id` marks the work of an agent called from another conversation,
which shows it. `scan_id` marks a turn of a scan's research
(`docs/guides/scan-research.md`); it is listed with its scan.
"""

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint, false, true

from app.models.base import BaseModel


class AgentConversation(BaseModel):
    """
    A persistent, vault-scoped conversation.
    """

    __tablename__ = 'agent_conversations'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    title = Column(String(200), nullable=False)

    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    provider_id = Column(String(64), nullable=True)

    pinned = Column(Boolean, nullable=False, default=False, server_default=false())
    archived_at = Column(DateTime(timezone=True), nullable=True)
    share_context = Column(Boolean, nullable=False, default=True, server_default=true())
    model = Column(String(128), nullable=True)
    sharing_confirmed_at = Column(DateTime(timezone=True), nullable=True)
    allowed_tools = Column(JSON, nullable=True)
    bypass_approvals = Column(Boolean, nullable=False, default=False, server_default=false())

    team_run_id = Column(Integer, nullable=True)
    scan_id = Column(Integer, nullable=True)
    parent_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=True)

    created_by_kind = Column(String(8), nullable=False, default='user', server_default='user')
    created_by_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    last_seq = Column(Integer, nullable=False, default=0, server_default='0')
    last_event_id = Column(Integer, nullable=True)
    last_message_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_agent_conversations_vault', 'vault_id', 'archived_at', 'last_message_at'),
        Index('ix_agent_conversations_agent', 'agent_id', 'vault_id'),
    )


class AgentMessage(BaseModel):
    """
    One message of a conversation.
    """

    __tablename__ = 'agent_messages'

    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    seq = Column(Integer, nullable=False)

    sender_kind = Column(String(8), nullable=False)
    sender_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    sender_key = Column(String(48), nullable=False)

    type = Column(String(24), nullable=False, default='text', server_default='text')
    content = Column(Text, nullable=False, default='', server_default='')
    refs = Column(JSON, nullable=False, default=lambda: [])
    task_id = Column(Integer, ForeignKey('agent_tasks.id', ondelete='SET NULL'), nullable=True)

    delivery = Column(String(12), nullable=False, default='queued', server_default='queued')
    failed_reason = Column(String(64), nullable=True)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    failed_at = Column(DateTime(timezone=True), nullable=True)
    attempts = Column(Integer, nullable=False, default=0, server_default='0')

    streaming = Column(Boolean, nullable=False, default=False, server_default=false())
    share_sensitive = Column(Boolean, nullable=False, default=False, server_default=false())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    idempotency_key = Column(String(128), nullable=True)

    __table_args__ = (
        UniqueConstraint('conversation_id', 'seq', name='uq_agent_message_seq'),
        UniqueConstraint('conversation_id', 'sender_key', 'idempotency_key', name='uq_agent_message_idempotency'),
        Index('ix_agent_messages_delivery', 'delivery', 'conversation_id'),
    )
