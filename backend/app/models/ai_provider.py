"""
Model providers and their usage (`docs/agents/model-providers.md`).

A provider is configured by the user: its kind, base URL, whether it is
remote or local (with the exact host and port authorised for a local
one), the default model, limits, optional pricing and token budgets. Its
credential is never stored here: it lives encrypted in `system_configs`
(`app.services.providers.secrets`); `secret_hint` keeps its last four
characters for display.

Each provider has one registry agent (`connection_type = 'provider'`)
backed by an internal token (`purpose = 'provider'`) that holds its
grants, so the Bridge, permissions and audit treat it like any agent.

Usage rows record tokens as the provider reported them and the cost
estimated from the pricing at that time; provider and conversation are
plain ids so the record survives their deletion.
"""

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, String, Text, true

from app.models.base import BaseModel


class AiProvider(BaseModel):
    """
    One configured model provider.
    """

    __tablename__ = 'ai_providers'

    kind = Column(String(32), nullable=False)
    display_name = Column(String(120), nullable=False)
    base_url = Column(String(500), nullable=False)

    mode = Column(String(8), nullable=False, default='remote', server_default='remote')
    local_host = Column(String(255), nullable=True)
    local_port = Column(Integer, nullable=True)

    model = Column(String(128), nullable=True)
    context_limit = Column(Integer, nullable=True)
    max_output_tokens = Column(Integer, nullable=False, default=4096, server_default='2048')
    timeout_seconds = Column(Integer, nullable=False, default=60, server_default='60')

    price_input_per_mtok = Column(Float, nullable=True)
    price_output_per_mtok = Column(Float, nullable=True)

    budget_conversation_tokens = Column(Integer, nullable=True)
    budget_daily_tokens = Column(Integer, nullable=True)

    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    secret_hint = Column(String(8), nullable=True)

    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    token_id = Column(Integer, ForeignKey('agent_tokens.id', ondelete='SET NULL'), nullable=True)

    last_test_at = Column(DateTime(timezone=True), nullable=True)
    last_test_ok = Column(Boolean, nullable=True)
    last_test_error = Column(Text, nullable=True)
    last_test_code = Column(String(32), nullable=True)


class AiUsage(BaseModel):
    """
    Token usage of one model call.
    """

    __tablename__ = 'ai_usage'

    provider_id = Column(Integer, nullable=True)
    conversation_id = Column(Integer, nullable=True)
    model = Column(String(128), nullable=True)

    input_tokens = Column(Integer, nullable=False, default=0, server_default='0')
    output_tokens = Column(Integer, nullable=False, default=0, server_default='0')
    estimated_cost = Column(Float, nullable=True)

    __table_args__ = (
        Index('ix_ai_usage_provider', 'provider_id', 'created_at'),
        Index('ix_ai_usage_conversation', 'conversation_id'),
    )
