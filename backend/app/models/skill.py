"""
The Skills Engine registry (`docs/design/skills-engine.md`, "Data").

`skills` is one skill in one scope: built-in (shipped with Phantom),
global (the user's library) or a workspace's own (removed with the workspace).
Its id (`slug`) is unique within the scope; the same id in a narrower
scope shadows the wider one. `current_number` points at the current row
of `skill_versions`, whose rows are immutable: every saved change is a
new version, a restore copies an old one forward.

`skill_settings` turns a built-in or global skill on or off for one
workspace without touching the library. `skill_usage` records which skill
version and part a conversation received, with the tokens it cost, for
the "in use" chips, the conversation budget and audit.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, true
from sqlalchemy.sql import func

from app.database import Base
from app.models.base import BaseModel


class Skill(BaseModel):
    """
    One skill in one scope.

    `scope_key` is `builtin`, `global` or `workspace:<id>`, so the slug is
    unique per scope with a plain unique constraint. `enabled` is the
    user's switch; seeding built-in skills never changes it.
    """

    __tablename__ = 'skills'

    slug = Column(String(64), nullable=False)
    scope = Column(String(8), nullable=False)

    current_number = Column(Integer, nullable=False, default=1, server_default='1')
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())

    __table_args__ = (
        UniqueConstraint('scope', 'slug', name='uq_skill_scope_slug'),
    )

    def __repr__(self) -> str:
        """
        Text representation of a skill.
        """

        return f'<Skill {self.scope}/{self.slug}>'


class SkillVersion(Base):
    """
    One immutable state of a skill: its whole content and metadata.

    The front matter fields are stored as JSON exactly as validated;
    `instructions` is the core and `sections` the named sections, so a
    `SKILL.md` export is rebuilt from the row. `flags` are the findings of
    the instruction scanner at save time; `checksum` is the SHA-256 of the
    canonical content, so saving unchanged content adds no version.
    """

    __tablename__ = 'skill_versions'

    id = Column(Integer, primary_key=True)
    skill_id = Column(Integer, ForeignKey('skills.id', ondelete='CASCADE'), nullable=False)
    number = Column(Integer, nullable=False)

    version = Column(String(48), nullable=False)
    name = Column(String(120), nullable=False)
    summary = Column(String(200), nullable=False)
    category = Column(String(40), nullable=False)

    instructions = Column(Text, nullable=False, default='')
    sections = Column(JSON, nullable=False, default=list)
    checklist = Column(JSON, nullable=False, default=list)
    references = Column(JSON, nullable=False, default=list)

    applies_to = Column(JSON, nullable=False, default=dict)
    requires_context = Column(JSON, nullable=False, default=list)
    requires_grants = Column(JSON, nullable=False, default=list)
    compatible_with = Column(JSON, nullable=False, default=list)
    depends_on = Column(JSON, nullable=False, default=list)
    config = Column(JSON, nullable=False, default=dict)
    provenance = Column(JSON, nullable=False, default=dict)
    flags = Column(JSON, nullable=False, default=list)

    size = Column(Integer, nullable=False, default=0)
    checksum = Column(String(64), nullable=False)
    author = Column(String(120), nullable=False, default='')
    actor = Column(String(8), nullable=False, default='user')
    restored_from = Column(Integer, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        UniqueConstraint('skill_id', 'number', name='uq_skill_version_number'),
    )


class SkillUsage(Base):
    """
    One skill part a conversation received.

    `slug` and `version` are copied so the record outlives the skill;
    `tokens` is the estimate the conversation budget counts.
    """

    __tablename__ = 'skill_usage'

    id = Column(Integer, primary_key=True)
    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=False)
    skill_id = Column(Integer, ForeignKey('skills.id', ondelete='SET NULL'), nullable=True)

    slug = Column(String(64), nullable=False)
    scope = Column(String(8), nullable=False)
    number = Column(Integer, nullable=False)
    version = Column(String(48), nullable=False)
    part = Column(String(96), nullable=False)
    tokens = Column(Integer, nullable=False, default=0)
    actor = Column(String(8), nullable=False, default='agent')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index('ix_skill_usage_conversation', 'conversation_id', 'id'),
    )
