"""
API representations of the skill registry.

Summaries carry metadata only (what a library list and a suggestion
need); a full read adds the content, the resolved references, the
scanner flags and the checks (`app.schemas.skills.checks`).
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel

from app.schemas.skills.checks import FlagRead, IssueRead, ReferenceRead, SkillChecks


class SkillSummary(BaseModel):
    """
    A skill's metadata, as libraries and suggestions show it.
    """

    id:              str
    scope:           str
    name:            str
    summary:         str
    category:        str
    version:         str
    number:          int
    enabled:         bool
    library_enabled: bool
    read_only:       bool
    origin:          str
    author:          str
    license:         str
    applies_to:      Dict[str, Any]
    requires_grants: List[str]
    checklist_count: int
    sections:        List[str]
    flag_count:      int
    shadows:         List[str] = []
    updated_at:      Optional[datetime] = None


class SectionRead(BaseModel):
    """
    One section with its token estimate.
    """

    name:   str
    body:   str
    tokens: int


class SkillRead(SkillSummary):
    """
    A whole skill: content, references, flags and checks.
    """

    requires_context: List[Dict[str, Any]]
    compatible_with:  List[str]
    depends_on:       List[Dict[str, Any]]
    config:           Dict[str, Any]
    provenance:       Dict[str, Any]
    checklist:        List[Dict[str, Any]]
    instructions:     str
    section_bodies:   List[SectionRead]
    references:       List[ReferenceRead]
    flags:            List[FlagRead]
    checks:           SkillChecks
    checksum:         str
    version_count:    int
    warnings:         List[IssueRead] = []


class SkillPage(BaseModel):
    """
    A library listing.
    """

    items: List[SkillSummary]
    total: int


class CategoryRead(BaseModel):
    """
    A category with the number of visible skills in it.
    """

    id:    str
    label: str
    count: int


class VersionSummary(BaseModel):
    """
    One version without its content.
    """

    number:        int
    version:       str
    name:          str
    checksum:      str
    author:        str
    actor:         str
    restored_from: Optional[int] = None
    flag_count:    int
    current:       bool
    created_at:    Optional[datetime] = None


class VersionRead(VersionSummary):
    """
    One version with its content and its `SKILL.md`.
    """

    document: Dict[str, Any]
    markdown: str


class DiffRead(BaseModel):
    """
    What changed between two versions: the fields and a unified diff of
    their `SKILL.md` texts.
    """

    from_number:  int
    to_number:    int
    from_version: str
    to_version:   str
    changed:      List[str]
    diff:         str


class SuggestionRead(BaseModel):
    """
    One suggested skill: metadata only.
    """

    id:              str
    scope:           str
    name:            str
    summary:         str
    category:        str
    version:         str
    score:           int
    reasons:         List[str]
    preselect:       bool
    missing_context: List[str]
    missing_grants:  List[str]


class SuggestRead(BaseModel):
    """
    Suggestions for a context.
    """

    items: List[SuggestionRead]


class ContentRead(BaseModel):
    """
    One disclosed part of a skill, wrapped as reference material.
    """

    id:                 str
    scope:              str
    version:            str
    number:             int
    part:               str
    reference_material: bool = True
    notice:             str
    text:               Optional[str] = None
    tokens:             int = 0
    total_tokens:       int = 0
    truncated:          bool = False
    budget:             int = 0
    budget_exhausted:   bool = False
    sections:           List[Dict[str, Any]] = []
    references:         List[ReferenceRead] = []
    missing_grants:     List[str] = []


class UsageRead(BaseModel):
    """
    One skill part a conversation received.
    """

    conversation_id: int
    id:              str
    scope:           str
    number:          int
    version:         str
    part:            str
    tokens:          int
    actor:           str
    created_at:      Optional[datetime] = None
