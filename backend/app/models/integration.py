"""
Slack and Linear (`docs/design/integrations.md`).

An `Integration` is the one connection to a service: its tokens encrypted
together with the configuration key, and the channels or teams the user
allowed. An `IntegrationQuestion` is what somebody asked there and what
left Phantom as the answer; its event id is unique, so nothing is answered
twice. Questions stay when the service is disconnected.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false

from app.models.base import BaseModel


class Integration(BaseModel):
    """
    The connection to one service.
    """

    __tablename__ = 'integrations'

    kind = Column(String(16), nullable=False, unique=True)
    account_id = Column(String(64), nullable=False)
    account = Column(String(200), nullable=False)
    acts_as = Column(String(200), nullable=False)
    is_app = Column(Boolean, nullable=False, default=False, server_default=false())

    secrets = Column(Text, nullable=False)
    token_hint = Column(String(8), nullable=False)

    places = Column(JSON, nullable=False, default=list)
    default_place_id = Column(String(64), nullable=True)
    provider_id = Column(Integer, ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True)
    paused = Column(Boolean, nullable=False, default=False, server_default=false())
    link_base_url = Column(String(300), nullable=True)
    connected_at = Column(DateTime(timezone=True), nullable=False)


class IntegrationQuestion(BaseModel):
    """
    One question and its answer.
    """

    __tablename__ = 'integration_questions'

    kind = Column(String(16), nullable=False)
    event_id = Column(String(128), nullable=False)
    place_id = Column(String(64), nullable=False)
    place_name = Column(String(200), nullable=False)
    thread = Column(String(64), nullable=True)
    asker = Column(String(200), nullable=False)
    private = Column(Boolean, nullable=False, default=False, server_default=false())

    question = Column(Text, nullable=False)
    answer = Column(Text, nullable=True)
    state = Column(String(12), nullable=False)
    reason = Column(String(200), nullable=True)
    finding_ids = Column(JSON, nullable=False, default=list)
    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='SET NULL'), nullable=True, index=True)
    asked_at = Column(DateTime(timezone=True), nullable=False)
    answered_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint('kind', 'event_id', name='uq_integration_question_event'),
        Index('ix_integration_questions_recent', 'kind', 'asked_at'),
        Index('ix_integration_questions_thread', 'kind', 'place_id', 'thread'),
    )
