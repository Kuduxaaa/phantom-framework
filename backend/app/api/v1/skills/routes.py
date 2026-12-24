"""
The routes of one skill library, built twice: for the global library
(`/skills`: built-in and global skills) and for a vault's view
(`/vaults/{vault_id}/skills`: its own skills shadow the library's).
Version history and export are added by `history`.
"""

from typing import Annotated, Callable, List, Optional

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.deps import Skills
from app.api.v1.skills.history import add_history
from app.api.v1.skills.params import Layer, SkillId, UserOnly
from app.core.skills.limits import MAX_BUDGET, MAX_SEARCH_CHARS, MIN_BUDGET
from app.schemas.skills import (
    CategoryRead,
    ContentRead,
    SkillCopy,
    SkillImport,
    SkillPage,
    SkillRead,
    SkillSource,
    SuggestRead,
    SuggestRequest,
    UsageRead,
    ValidationRead,
)
from app.services.skills import Library


def build(prefix: str, library: Callable[..., Library]) -> APIRouter:
    """
    The routes of one library.

    Args:
        prefix: Route prefix.
        library: Dependency giving the library of a request.

    Returns:
        The router; fixed paths come before `/{skill_id}`.
    """

    router = APIRouter(prefix=prefix, tags=['skills'])
    Lib = Annotated[Library, Depends(library)]

    @router.get('', response_model=SkillPage)
    async def list_skills(
        skills:   Skills,
        lib:      Lib,
        q:        Annotated[Optional[str], Query(max_length=MAX_SEARCH_CHARS)] = None,
        category: Optional[str] = None,
        scope:    Layer = None,
        enabled:  Optional[bool] = None,
    ) -> SkillPage:
        """
        The visible skills, searched and filtered, metadata only.
        """

        return await skills.registry.list(lib, q, category, scope, enabled)

    @router.post('', response_model=SkillRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
    async def create_skill(payload: SkillSource, skills: Skills, lib: Lib) -> SkillRead:
        """
        Create a skill in this library from Markdown or structured fields.
        """

        return await skills.changes.create(lib, payload)

    @router.get('/categories', response_model=List[CategoryRead])
    async def categories(skills: Skills, lib: Lib) -> List[CategoryRead]:
        """
        Every category with its number of visible skills.
        """

        return await skills.registry.categories(lib)

    @router.post('/validate', response_model=ValidationRead)
    async def validate_skill(payload: SkillSource, skills: Skills, lib: Lib) -> ValidationRead:
        """
        Validate content without saving: schema, limits, flagged
        instructions, references, dependencies and capabilities.
        """

        return await skills.transfer.validate(lib, payload)

    @router.post('/import', response_model=SkillRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
    async def import_skill(payload: SkillImport, skills: Skills, lib: Lib) -> SkillRead:
        """
        Import a SKILL.md; with replace, as a new version of the skill with its id.
        """

        return await skills.transfer.import_skill(lib, payload)

    @router.post('/suggest', response_model=SuggestRead)
    async def suggest(payload: SuggestRequest, skills: Skills, lib: Lib) -> SuggestRead:
        """
        Enabled skills relevant to a workspace context, metadata only.
        """

        target = lib if lib.vault_id is not None or payload.vault_id is None else Library(payload.vault_id)

        return await skills.suggestions.suggest(target, payload, payload.limit)

    @router.get('/usage', response_model=List[UsageRead])
    async def usage(conversation_id: Annotated[int, Query(ge=1)], skills: Skills, lib: Lib) -> List[UsageRead]:
        """
        The skill parts a conversation received.
        """

        return await skills.content.used(lib, conversation_id)

    @router.get('/{skill_id}', response_model=SkillRead)
    async def get_skill(
        skill_id:        SkillId,
        skills:          Skills,
        lib:             Lib,
        scope:           Layer = None,
        reader_vault_id: Annotated[Optional[int], Query(ge=1, description='Resolve object references in this workspace.')] = None,
    ) -> SkillRead:
        """
        One skill with content, references, flags and checks.
        """

        return await skills.registry.get(lib, skill_id, scope, reader_vault_id)

    @router.put('/{skill_id}', response_model=SkillRead, dependencies=UserOnly)
    async def save_skill(skill_id: SkillId, payload: SkillSource, skills: Skills, lib: Lib) -> SkillRead:
        """
        Save a new version (unchanged content adds none; a version given must be greater).
        """

        return await skills.changes.save(lib, skill_id, payload)

    @router.delete('/{skill_id}', status_code=status.HTTP_204_NO_CONTENT, dependencies=UserOnly)
    async def delete_skill(skill_id: SkillId, skills: Skills, lib: Lib) -> Response:
        """
        Delete a skill of this library with its versions (built-in skills cannot be deleted).
        """

        await skills.changes.delete(lib, skill_id)

        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @router.post('/{skill_id}/enable', response_model=SkillRead, dependencies=UserOnly)
    async def enable_skill(skill_id: SkillId, skills: Skills, lib: Lib, scope: Layer = None) -> SkillRead:
        """
        Turn a skill on (for a vault: only in that vault).
        """

        return await skills.changes.set_enabled(lib, skill_id, True, scope)

    @router.post('/{skill_id}/disable', response_model=SkillRead, dependencies=UserOnly)
    async def disable_skill(skill_id: SkillId, skills: Skills, lib: Lib, scope: Layer = None) -> SkillRead:
        """
        Turn a skill off (for a vault: only in that vault).
        """

        return await skills.changes.set_enabled(lib, skill_id, False, scope)

    @router.post('/{skill_id}/copy', response_model=SkillRead, status_code=status.HTTP_201_CREATED, dependencies=UserOnly)
    async def copy_skill(skill_id: SkillId, payload: SkillCopy, skills: Skills, lib: Lib) -> SkillRead:
        """
        Copy a visible skill (e.g. a built-in one) into this library.
        """

        return await skills.changes.copy(lib, skill_id, payload)

    @router.get('/{skill_id}/content', response_model=ContentRead)
    async def content(
        skill_id:        SkillId,
        skills:          Skills,
        lib:             Lib,
        part:            Annotated[str, Query(max_length=96, description='metadata, core or section:<name>.')] = 'core',
        max_tokens:      Annotated[Optional[int], Query(ge=MIN_BUDGET, le=MAX_BUDGET)] = None,
        conversation_id: Annotated[Optional[int], Query(ge=1)] = None,
        scope:           Layer = None,
    ) -> ContentRead:
        """
        One part of a skill under a token budget, wrapped as reference material.
        """

        return await skills.content.content(lib, skill_id, part, max_tokens, conversation_id, scope)

    add_history(router, Lib)

    return router
