"""
Ranking skills against a workspace context (`docs/design/skills-engine.md`,
"How skills reach a conversation", step 1).

Binding is explicit: a skill is offered because its `applies_to` names
the open module, an object kind or its state, or an asset technology,
never because a model matched its description. Topic words only break
ties. A match on an object's state is deterministic (a finding in
`triaging` preselects finding validation) and marks the suggestion as a
preselection.
"""

import re

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field

from app.core.skills.limits import MAX_CONTEXT_OBJECTS, MAX_LIST_ITEMS, MAX_TOPIC_CHARS


MODULE_SCORE = 3

KIND_SCORE = 4

STATE_SCORE = 6

TECHNOLOGY_SCORE = 2

TOPIC_SCORE = 1

TOPIC_CAP = 3

CONTEXT_SCORE = 1


class ContextObject(BaseModel):
    """
    One open or selected object of the context.
    """

    model_config = ConfigDict(extra='forbid')

    kind:   str = Field(min_length=1, max_length=40)
    id:     Optional[int] = Field(default=None, ge=1)
    status: Optional[str] = Field(default=None, max_length=40)


class SuggestContext(BaseModel):
    """
    What the reader is working on.
    """

    model_config = ConfigDict(extra='forbid')
    module:       Optional[str] = Field(default=None, max_length=40, pattern=r'^[a-z_-]+$')
    objects:      List[ContextObject] = Field(default_factory=list, max_length=MAX_CONTEXT_OBJECTS)
    technologies: List[str] = Field(default_factory=list, max_length=MAX_LIST_ITEMS)
    topic:        Optional[str] = Field(default=None, max_length=MAX_TOPIC_CHARS)


@dataclass(frozen=True)
class Candidate:
    """
    What ranking needs of a skill.
    """

    key:              Any
    name:             str
    summary:          str
    category:         str
    applies_to:       Dict[str, Any]
    requires_context: List[Dict[str, Any]]


@dataclass
class Ranked:
    """
    One ranked skill.

    Attributes:
        candidate: The skill.
        score: Higher is more relevant.
        reasons: Why it was offered.
        preselect: A deterministic state match.
        missing_context: Object kinds it needs that are not in the context.
    """

    candidate:       Candidate
    score:           int = 0
    reasons:         List[str] = field(default_factory=list)
    preselect:       bool = False
    missing_context: List[str] = field(default_factory=list)


def words(text: Optional[str]) -> set:
    """
    Distinct lowercase words of three letters or more.
    """

    return {word for word in re.findall(r'[a-z0-9]{3,}', (text or '').lower())}


def score_objects(ranked: Ranked, matches: Sequence[Dict[str, Any]], objects: Sequence[ContextObject]) -> None:
    """
    Score object kinds and states.
    """

    for match in matches:
        states = match.get('status') or []

        for item in objects:
            if item.kind != match.get('kind'):
                continue

            if states and item.status in states:
                ranked.score += STATE_SCORE
                ranked.preselect = True
                ranked.reasons.append(f'{item.kind} is {item.status}')

            elif not states:
                ranked.score += KIND_SCORE
                ranked.reasons.append(f'{item.kind} in context')

            elif item.status is None:
                ranked.score += KIND_SCORE // 2
                ranked.reasons.append(f'{item.kind} in context')


def rank_one(candidate: Candidate, context: SuggestContext) -> Ranked:
    """
    Score one skill.
    """

    ranked = Ranked(candidate)
    applies = candidate.applies_to or {}

    if context.module and context.module in (applies.get('modules') or []):
        ranked.score += MODULE_SCORE
        ranked.reasons.append(f'module {context.module}')

    score_objects(ranked, applies.get('objects') or [], context.objects)

    technologies = {item.lower() for item in context.technologies} & set(applies.get('technologies') or [])

    for technology in sorted(technologies):
        ranked.score += TECHNOLOGY_SCORE
        ranked.reasons.append(f'technology {technology}')

    if ranked.score:
        topic = words(context.topic) & words(f'{candidate.name} {candidate.summary} {candidate.category}')
        ranked.score += min(TOPIC_CAP, len(topic)) * TOPIC_SCORE

        present = {item.kind for item in context.objects}
        ranked.missing_context = [item['kind'] for item in candidate.requires_context if item['kind'] not in present]
        ranked.score += 0 if ranked.missing_context else CONTEXT_SCORE

    return ranked


def rank(candidates: Sequence[Candidate], context: SuggestContext, limit: int) -> List[Ranked]:
    """
    The relevant skills, most relevant first.

    Args:
        candidates: Enabled skills.
        context: The reader's context.
        limit: Most suggestions returned.

    Returns:
        Skills with a positive score; preselections first, then by
        score and name.
    """

    ranked = [item for item in (rank_one(candidate, context) for candidate in candidates) if item.score > 0]
    ranked.sort(key=lambda item: (not item.preselect, -item.score, item.candidate.name.lower()))

    return ranked[:limit]
