"""
Outgoing webhooks and their deliveries (`docs/guides/webhooks.md`).

A webhook sends the events it subscribes to, to one URL, as Phantom's JSON or as a chat message
(Slack, Microsoft Teams, Discord), signed with its secret (kept
encrypted with the configuration key), or as an email through the user's
SMTP server (its password encrypted the same way), or as a Splunk HTTP
Event Collector event with its encrypted token. Every delivery is kept with its attempts, last
status and next retry, newest first, so the user can see what was sent
and send it again.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, func, true

from app.database import Base


class Webhook(Base):
    __tablename__ = 'webhooks'

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    url = Column(String(2000), nullable=False)
    mode = Column(String(8), nullable=False, default='remote', server_default='remote')
    host = Column(String(255), nullable=True)
    port = Column(Integer, nullable=True)
    format = Column(String(10), nullable=False, default='phantom', server_default='phantom')
    events = Column(JSON, nullable=False, default=list)
    secret = Column(Text, nullable=False)
    email_to = Column(JSON, nullable=True)
    smtp_username = Column(String(200), nullable=True)
    smtp_password = Column(Text, nullable=True)
    auth_token = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class WebhookDelivery(Base):
    __tablename__ = 'webhook_deliveries'

    id = Column(Integer, primary_key=True)
    webhook_id = Column(Integer, ForeignKey('webhooks.id', ondelete='CASCADE'), nullable=False)
    delivery_id = Column(String(36), nullable=False, unique=True)
    event = Column(String(40), nullable=False)
    payload = Column(JSON, nullable=False)
    status = Column(String(12), nullable=False, default='pending', server_default='pending')
    attempts = Column(Integer, nullable=False, default=0, server_default='0')
    response_code = Column(Integer, nullable=True)
    error = Column(String(300), nullable=True)
    next_attempt_at = Column(DateTime(timezone=True), nullable=True)
    delivered_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_webhook_delivery_due', 'status', 'next_attempt_at'),
        Index('ix_webhook_delivery_hook', 'webhook_id', 'id'),
    )
