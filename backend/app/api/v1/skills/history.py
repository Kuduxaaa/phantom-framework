"""
Version history and export routes of the skill library.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Query, Response

from app.api.deps import Skills
from app.api.v1.skills.params import Layer, SkillId, UserOnly
from app.schemas.skills import DiffRead, SkillRead, VersionRead, VersionSummary


def add_history(router: APIRouter) -> None:
    """
    Add the export, version, diff and restore routes to the skill router.

    Args:
        router: The library's router.
    """

    @router.get('/{skill_id}/export')
    async def export_skill(
        skill_id: SkillId,
        skills:   Skills,
        version:  Annotated[Optional[int], Query(ge=1, description='Version number; the current one by default.')] = None,
        scope:    Layer = None,
    ) -> Response:
        """
        The skill as a SKILL.md file.
        """

        exported = await skills.transfer.export(skill_id, version, scope)

        return Response(
            content    = exported.text,
            media_type = 'text/markdown; charset=utf-8',
            headers    = {'Content-Disposition': f'attachment; filename="{exported.filename}"', 'X-Content-Type-Options': 'nosniff'},
        )

    @router.get('/{skill_id}/versions', response_model=List[VersionSummary])
    async def versions(skill_id: SkillId, skills: Skills, scope: Layer = None) -> List[VersionSummary]:
        """
        Every version, newest first.
        """

        return await skills.versions.history(skill_id, scope)

    @router.get('/{skill_id}/versions/{number}', response_model=VersionRead)
    async def version(skill_id: SkillId, number: int, skills: Skills, scope: Layer = None) -> VersionRead:
        """
        One version with its content and SKILL.md.
        """

        return await skills.versions.version(skill_id, number, scope)

    @router.get('/{skill_id}/diff', response_model=DiffRead)
    async def diff(
        skill_id: SkillId,
        skills:   Skills,
        first:    Annotated[int, Query(ge=1, alias='from')],
        second:   Annotated[Optional[int], Query(ge=1, alias='to')] = None,
        scope:    Layer = None,
    ) -> DiffRead:
        """
        The changed fields and a unified diff between two versions.
        """

        return await skills.versions.diff(skill_id, first, second, scope)

    @router.post('/{skill_id}/versions/{number}/restore', response_model=SkillRead, dependencies=UserOnly)
    async def restore(skill_id: SkillId, number: int, skills: Skills) -> SkillRead:
        """
        Make an old version current again, as a new version.
        """

        return await skills.versions.restore(skill_id, number)
