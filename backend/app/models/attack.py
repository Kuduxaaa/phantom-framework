"""
Intruder attacks and their results (`docs/guides/intruder.md`).

An attack belongs to a workspace (ON DELETE CASCADE) and its results to the
attack. Status, strategy and actor are stored as their values, so the
columns need no database enum types. Configuration is kept as the JSON
the API accepted; `app.core.intruder.build_plan` compiles it.
"""

import enum

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    false,
    true,
)

from app.database import Base
from app.models.base import BaseModel


class AttackStatus(str, enum.Enum):
    """
    Lifecycle of an attack.

    DRAFT attacks are being configured; RUNNING ones send requests;
    PAUSED ones keep their place and can resume; COMPLETED, CANCELLED and
    FAILED are final.
    """

    DRAFT     = 'draft'
    RUNNING   = 'running'
    PAUSED    = 'paused'
    COMPLETED = 'completed'
    CANCELLED = 'cancelled'
    FAILED    = 'failed'


class Attack(BaseModel):
    """
    One Intruder attack.

    `total` is computed when the attack starts. `sent`, `errors` and
    `matched` count stored results; `next_index` is where a paused attack
    resumes. `source_flow_id` names the history flow the template came
    from, as a plain id so it survives clearing the history. `error`
    holds why an attack failed or was paused by a restart.
    """

    __tablename__ = 'attacks'

    name = Column(String(255), nullable=False)
    status = Column(String(16), default=AttackStatus.DRAFT.value, server_default=AttackStatus.DRAFT.value, nullable=False)
    actor = Column(String(8), default='user', server_default='user', nullable=False)
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    strategy = Column(String(16), nullable=False)
    source_flow_id = Column(Integer, nullable=True)

    scheme = Column(String(8), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    template = Column(Text, nullable=False)
    positions = Column(JSON, nullable=False, default=lambda: [])
    payload_sets = Column(JSON, nullable=False, default=lambda: [])
    matchers = Column(JSON, nullable=False, default=lambda: [])
    options = Column(JSON, nullable=False, default=lambda: {})

    total = Column(Integer, default=0, server_default='0', nullable=False)
    sent = Column(Integer, default=0, server_default='0', nullable=False)
    errors = Column(Integer, default=0, server_default='0', nullable=False)
    matched = Column(Integer, default=0, server_default='0', nullable=False)
    next_index = Column(Integer, default=0, server_default='0', nullable=False)

    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    error = Column(Text, nullable=True)

    __table_args__ = (
        Index('ix_attack_status', 'status'),
    )


class AttackResult(Base):
    """
    One request an attack sent, or refused to send.

    `idx` is the request's index in the strategy's order. `payloads` is
    `[{position, value, captured}]` for the positions that got a payload;
    `payload_text` joins the values for search. Bodies keep at most the
    capture body limit (`*_truncated`). `status_code` is 0 and
    `duration_ms` 0 when there was no response; `sent` is false when the
    request was refused before sending (scope, processing, guard).
    """

    __tablename__ = 'attack_results'

    id = Column(Integer, primary_key=True)
    attack_id = Column(Integer, ForeignKey('attacks.id', ondelete='CASCADE'), nullable=False)
    idx = Column(Integer, nullable=False)

    payloads = Column(JSON, nullable=False, default=lambda: [])
    payload_text = Column(Text, nullable=True)

    method = Column(String(16), nullable=False)
    url = Column(Text, nullable=False)
    request_headers = Column(JSON, nullable=False, default=lambda: [])
    request_body = Column(LargeBinary, nullable=True)
    request_size = Column(Integer, default=0, server_default='0', nullable=False)
    request_truncated = Column(Boolean, default=False, server_default=false(), nullable=False)

    status_code = Column(Integer, default=0, server_default='0', nullable=False)
    response_headers = Column(JSON, nullable=False, default=lambda: [])
    response_body = Column(LargeBinary, nullable=True)
    response_size = Column(Integer, default=0, server_default='0', nullable=False)
    response_truncated = Column(Boolean, default=False, server_default=false(), nullable=False)
    mime_type = Column(String(255), nullable=True)
    duration_ms = Column(Integer, default=0, server_default='0', nullable=False)

    matched = Column(JSON, nullable=False, default=lambda: [])
    is_match = Column(Boolean, default=False, server_default=false(), nullable=False)
    error = Column(Text, nullable=True)
    sent = Column(Boolean, default=True, server_default=true(), nullable=False)
    attempts = Column(SmallInteger, default=1, server_default='1', nullable=False)
    observed_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint('attack_id', 'idx', name='uq_attack_result_idx'),
        Index('ix_attack_result_status', 'attack_id', 'status_code', 'idx'),
        Index('ix_attack_result_length', 'attack_id', 'response_size', 'idx'),
        Index('ix_attack_result_time', 'attack_id', 'duration_ms', 'idx'),
    )
