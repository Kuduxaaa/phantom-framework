"""
Skill resources: the library (built-in and global skills, metadata only)
and one library skill (metadata and its core as reference material).
"""

import re

from typing import Any, Dict

from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError
from app.core.redaction import redact_text
from app.core.skills.document import SLUG
from app.mcp.resources.registry import resource
from app.mcp.toolkit import Toolkit


SKILLS = 'phantom://skills'

SKILL = 'phantom://skills/{skill_id}'


def register(toolkit: Toolkit) -> None:
    """
    Register the skill resources.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @resource(
        toolkit, SKILLS, 'skills', 'The enabled built-in and global skills, metadata only. Changes when a skill is saved, switched or removed.',
        requires=(Resource.SKILLS, Action.READ),
    )
    async def skills() -> Dict[str, Any]:
        """
        The library.
        """

        async with toolkit.services() as services:
            return (await services.skills.registry.list(enabled=True)).model_dump(mode='json')

    @resource(
        toolkit, SKILL, 'skill', 'One built-in or global skill: metadata and its core, wrapped as reference material.',
        requires=(Resource.SKILLS, Action.READ),
    )
    async def skill(skill_id: str) -> Dict[str, Any]:
        """
        One skill's core.
        """

        if not re.match(SLUG, skill_id):
            raise InvalidValueError('skill_id is a skill id', details={'field': 'skill_id'})

        async with toolkit.services() as services:
            return (await services.skills.content.content(skill_id, 'core', redact=redact_text)).model_dump(mode='json')
