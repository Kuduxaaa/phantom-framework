"""
Repeater tabs and their sends (`docs/guides/repeater.md`).

A tab belongs to a workspace (ON DELETE CASCADE) and its sends to the tab.
The flow a tab was opened from and the flow each send produced are
foreign keys with ON DELETE SET NULL: deleting or pruning history keeps
tabs and send rows, with their request text, and drops only the link.
The captured request itself is never changed; every send stores the
exact revision it sent, so the sends of a tab are its revision history.
"""

import enum

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, JSON, String, Text, false, true

from app.database import Base
from app.models.base import BaseModel


class SendStatus(str, enum.Enum):
    """
    Outcome of one send.

    COMPLETED sends got a response; FAILED ones ended with a network,
    TLS or redirect error (recorded in history like any replay);
    CANCELLED ones were stopped before the response was complete and
    record no flow.
    """

    COMPLETED = 'completed'
    FAILED    = 'failed'
    CANCELLED = 'cancelled'


class RepeaterTab(BaseModel):
    """
    One Repeater tab: a draft request, its target and settings.

    Open tabs are ordered by `position`; a closed tab has `closed_at` and
    can be reopened. `name` is None while the interface derives a label
    from the request. `host` and `port` are None when the Host header or
    an absolute request target names the destination.
    """

    __tablename__ = 'repeater_tabs'

    name = Column(String(255), nullable=True)
    position = Column(Integer, default=0, server_default='0', nullable=False)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    source_flow_id = Column(Integer, ForeignKey('proxy_flows.id', ondelete='SET NULL'), nullable=True)
    actor = Column(String(8), default='user', server_default='user', nullable=False)

    raw = Column(Text, default='', nullable=False)
    scheme = Column(String(8), default='https', server_default='https', nullable=False)
    host = Column(String(255), nullable=True)
    port = Column(Integer, nullable=True)

    follow_redirects = Column(Boolean, default=False, server_default=false(), nullable=False)
    timeout = Column(Integer, default=30, server_default='30', nullable=False)
    update_content_length = Column(Boolean, default=True, server_default=true(), nullable=False)

    note = Column(Text, nullable=True)
    session_profile_id = Column(Integer, ForeignKey('session_profiles.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        Index('ix_repeater_tab_order', 'closed_at', 'position'),
        Index('ix_repeater_tab_source', 'source_flow_id'),
    )


class RepeaterSend(Base):
    """
    One send of a tab: the request revision sent and its outcome.

    `raw`, `scheme`, `host`, `port` and `options` are the draft and
    settings at the time of sending; `method` and `url` are what they
    resolved to. `flow_id` is the replay flow recorded in history.
    `status_code` and `response_size` are copied from it so the history
    stays readable after the flow is pruned. `duration_ms` is the time
    until the response was read or the send ended.
    """

    __tablename__ = 'repeater_sends'

    id = Column(Integer, primary_key=True)
    tab_id = Column(Integer, ForeignKey('repeater_tabs.id', ondelete='CASCADE'), nullable=False)
    flow_id = Column(Integer, ForeignKey('proxy_flows.id', ondelete='SET NULL'), nullable=True)

    status = Column(String(16), nullable=False)
    actor = Column(String(8), default='user', server_default='user', nullable=False)

    method = Column(String(16), nullable=False)
    url = Column(Text, nullable=False)
    raw = Column(Text, nullable=False)
    scheme = Column(String(8), nullable=False)
    host = Column(String(255), nullable=True)
    port = Column(Integer, nullable=True)
    options = Column(JSON, nullable=False, default=lambda: {})

    status_code = Column(Integer, nullable=True)
    response_size = Column(Integer, nullable=True)
    duration_ms = Column(Integer, default=0, server_default='0', nullable=False)
    error = Column(Text, nullable=True)
    note = Column(Text, nullable=True)
    sent_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_repeater_send_tab', 'tab_id', 'id'),
        Index('ix_repeater_send_flow', 'flow_id'),
    )
