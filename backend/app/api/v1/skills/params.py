"""
Path and query parameters and the user-only guard shared by the skill
routes. Reads are open to the interface; every change (create, save,
import, copy, enable, disable, restore, delete) also refuses requests
that come through an agent transport, on top of the services' own
refusal inside agent calls.
"""

from typing import Annotated, Optional

from fastapi import Depends, Path, Query, Request

from app.api.v1.settings import refuse_agent_transport
from app.core.skills.document import SLUG


SkillId = Annotated[str, Path(pattern=SLUG, description='Skill id, e.g. finding-validation.')]

Layer = Annotated[Optional[str], Query(pattern=r'^(builtin|global)$', description='A specific scope instead of the visible skill.')]


def user_only(request: Request) -> None:
    """
    Refuse a change that arrives through an agent transport.

    Raises:
        PermissionDeniedError: Authorization or MCP headers are present.
    """

    refuse_agent_transport(request, 'skills', 'Skills')


UserOnly = [Depends(user_only)]
