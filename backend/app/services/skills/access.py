"""
Shared plumbing of the skill services: repositories, the effective skills,
the user-only guard and events.

The library holds built-in skills and the user's own (`global`); one of
the user's shadows the built-in one with the same id.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import NotFoundError, PermissionDeniedError
from app.core.skills.document import SkillDocument
from app.core.skills.vocabulary import SkillScope
from app.models import Skill, SkillVersion
from app.repositories import SkillRepository, SkillUsageRepository, SkillVersionRepository
from app.services.base import BaseService


EVENT = 'skill.updated'

DELETED_EVENT = 'skill.deleted'

PRECEDENCE = {SkillScope.GLOBAL.value: 0, SkillScope.BUILTIN.value: 1}


@dataclass
class Entry:
    """
    One skill with its current version and content as a library sees it.

    Attributes:
        skill: The skill row.
        version: Its current version.
        document: The validated content of that version.
        enabled: Whether it is on in this library.
        shadows: Wider scopes with the same id that this skill hides.
    """

    skill:    Skill
    version:  SkillVersion
    document: SkillDocument
    enabled:  bool
    shadows:  List[str] = field(default_factory=list)


def document_of(skill: Skill, version: SkillVersion) -> SkillDocument:
    """
    The content of a stored version.
    """

    return SkillDocument.model_validate({
        'id':               skill.slug,
        'name':             version.name,
        'summary':          version.summary,
        'category':         version.category,
        'version':          version.version,
        'applies_to':       version.applies_to or {},
        'requires_context': version.requires_context or [],
        'requires_grants':  version.requires_grants or [],
        'compatible_with':  version.compatible_with or [],
        'depends_on':       version.depends_on or [],
        'config':           version.config or {},
        'provenance':       version.provenance,
        'checklist':        version.checklist or [],
        'instructions':     version.instructions or '',
        'sections':         version.sections or [],
    })


def refuse_agents(operation: str) -> None:
    """
    Refuse a registry change inside an agent call: creating, editing,
    enabling, importing and deleting skills are user actions.

    Raises:
        PermissionDeniedError: Called on an agent's behalf.
    """

    if in_agent_call():
        raise PermissionDeniedError(
            'Skills are created, changed, enabled and imported by the user in the interface',
            details = {'operation': operation},
        )


class SkillAccess(BaseService):
    """
    Base of the skill services.
    """

    @property
    def skills(self) -> SkillRepository:
        """
        Skill repository.
        """

        return SkillRepository(self.session)

    @property
    def versions(self) -> SkillVersionRepository:
        """
        Version repository.
        """

        return SkillVersionRepository(self.session)

    @property
    def usage(self) -> SkillUsageRepository:
        """
        Usage records.
        """

        return SkillUsageRepository(self.session)

    async def open(self) -> None:
        """
        Refuse an agent that may not read skills.

        Raises:
            PermissionDeniedError: The grant is missing.
        """

        require(Resource.SKILLS, Action.READ)

    async def entries(self, every_layer: bool = False) -> List[Entry]:
        """
        The skills a library sees, the narrowest scope of each id first.

        Args:
            every_layer: Keep shadowed skills too.

        Returns:
            Entries ordered by id, then scope precedence.
        """

        await self.open()

        rows = await self.skills.visible()
        rows.sort(key=lambda row: (row[0].slug, PRECEDENCE[row[0].scope]))

        found: List[Entry] = []
        by_slug: Dict[str, Entry] = {}

        for skill, version in rows:
            enabled = bool(skill.enabled)
            entry = Entry(skill, version, document_of(skill, version), enabled)
            first = by_slug.get(skill.slug)

            if first is None:
                by_slug[skill.slug] = entry
                found.append(entry)

            else:
                first.shadows.append(skill.scope)

                if every_layer:
                    found.append(entry)

        return found

    async def entry(self, slug: str, scope: Optional[str] = None) -> Entry:
        """
        The skill a library sees under an id, or the one of a named scope.

        Raises:
            NotFoundError: No such skill in the library.
        """

        for item in await self.entries(every_layer=scope is not None):
            if item.skill.slug == slug and (scope is None or item.skill.scope == scope):
                return item

        raise NotFoundError('Skill', slug)

    async def owned(self, slug: str) -> Skill:
        """
        A skill saved in the library's own scope (the one writes go to).

        Raises:
            NotFoundError: No such skill in that scope.
        """

        await self.open()

        found = await self.skills.find(SkillScope.GLOBAL.value, slug)

        if found is None:
            raise NotFoundError('Skill', slug)

        return found

    async def changed(self, skill: Skill, event: str = EVENT) -> None:
        """
        Announce a change to a skill.
        """

        await self.announce(event, {'id': skill.slug, 'scope': skill.scope})
