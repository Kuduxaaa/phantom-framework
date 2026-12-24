"""
Request bodies of the skill registry (`docs/skills/format.md`).

Content arrives either as a whole `SKILL.md` text (`markdown`) or as
structured fields (`document`: the front matter keys plus `instructions`
and `sections`); exactly one of them. The engine validates both the same
way.
"""

from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.skills.document import SLUG
from app.core.skills.limits import MAX_SKILL_BYTES
from app.core.skills.ranking import SuggestContext


class SkillSource(BaseModel):
    """
    Skill content as `SKILL.md` text or as structured fields.
    """

    model_config = ConfigDict(extra='forbid')

    markdown: Optional[str] = Field(default=None, max_length=MAX_SKILL_BYTES)
    document: Optional[Dict[str, Any]] = None

    @model_validator(mode='after')
    def one_source(self) -> 'SkillSource':
        """
        Exactly one of markdown and document.
        """

        if (self.markdown is None) == (self.document is None):
            raise ValueError('send either markdown or document')

        return self


class SkillImport(SkillSource):
    """
    An imported `SKILL.md`; `replace` saves it as a new version of an
    existing skill with the same id instead of refusing.
    """

    replace: bool = False


class SkillCopy(BaseModel):
    """
    Copy a skill into the library or a workspace, optionally under a new id.
    """

    model_config = ConfigDict(extra='forbid')

    id:    Optional[str] = Field(default=None, pattern=SLUG)
    scope: Optional[str] = Field(default=None, pattern=r'^(builtin|global)$', description='The layer to copy from; the visible one by default.')


class SuggestRequest(SuggestContext):
    """
    A workspace context to rank skills against.
    """

    limit: int = Field(default=5, ge=1, le=10)
