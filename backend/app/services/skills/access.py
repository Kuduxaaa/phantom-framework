"""
Shared plumbing of the skill services: repositories, the library a call
works in, the effective skills of a vault, the user-only guard and
events.

A library is the global library (`vault_id` None: built-in and global
skills) or a vault's view of it (its own skills shadow global ones,
which shadow built-in ones). Reading a vault's view needs the reader to
reach that vault, so an agent limited to some vaults never sees another
vault's skills.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.skills.document import SkillDocument
from app.core.skills.vocabulary import SkillScope
from app.models import Skill, SkillVersion
from app.repositories import SkillRepository, SkillUsageRepository, SkillVaultSettingRepository, SkillVersionRepository
from app.services.base import BaseService
from app.services.vault_service import VaultService


EVENT = 'skill.updated'

DELETED_EVENT = 'skill.deleted'

PRECEDENCE = {SkillScope.VAULT.value: 0, SkillScope.GLOBAL.value: 1, SkillScope.BUILTIN.value: 2}


@dataclass(frozen=True)
class Library:
    """
    Where a call works: the global library or one vault's view.

    Attributes:
        vault_id: The vault, or None for the global library.
    """

    vault_id: Optional[int] = None

    @property
    def scope(self) -> str:
        """
        The scope new skills of this library are saved in.
        """

        return SkillScope.VAULT.value if self.vault_id is not None else SkillScope.GLOBAL.value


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
    def switches(self) -> SkillVaultSettingRepository:
        """
        Per-vault switches.
        """

        return SkillVaultSettingRepository(self.session)

    @property
    def usage(self) -> SkillUsageRepository:
        """
        Usage records.
        """

        return SkillUsageRepository(self.session)

    async def open(self, library: Library) -> None:
        """
        Require the library's vault and the reader's reach.

        Raises:
            NotFoundError: The vault does not exist.
            PermissionDeniedError: An agent without the vault.
        """

        if library.vault_id is None:
            return

        require(Resource.SKILLS, Action.READ, library.vault_id)
        await VaultService(self.session, self.bus).get(library.vault_id)

    async def entries(self, library: Library, every_layer: bool = False) -> List[Entry]:
        """
        The skills a library sees, the narrowest scope of each id first.

        Args:
            library: The library.
            every_layer: Keep shadowed skills too.

        Returns:
            Entries ordered by id, then scope precedence.
        """

        await self.open(library)

        rows = await self.skills.visible(library.vault_id)
        switches = await self.switches.of_vault(library.vault_id) if library.vault_id is not None else {}
        rows.sort(key=lambda row: (row[0].slug, PRECEDENCE[row[0].scope]))

        found: List[Entry] = []
        by_slug: Dict[str, Entry] = {}

        for skill, version in rows:
            enabled = bool(skill.enabled) if skill.scope == SkillScope.VAULT.value else switches.get(skill.id, bool(skill.enabled))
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

    async def entry(self, library: Library, slug: str, scope: Optional[str] = None) -> Entry:
        """
        The skill a library sees under an id, or the one of a named scope.

        Raises:
            NotFoundError: No such skill in the library.
            InvalidValueError: The scope cannot be seen from this library.
        """

        if scope == SkillScope.VAULT.value and library.vault_id is None:
            raise InvalidValueError('Workspace skills are read through their workspace', details={'field': 'scope'})

        for item in await self.entries(library, every_layer=scope is not None):
            if item.skill.slug == slug and (scope is None or item.skill.scope == scope):
                return item

        raise NotFoundError('Skill', slug)

    async def owned(self, library: Library, slug: str) -> Skill:
        """
        A skill saved in the library's own scope (the one writes go to).

        Raises:
            NotFoundError: No such skill in that scope.
        """

        await self.open(library)

        found = await self.skills.find(library.scope, library.vault_id, slug)

        if found is None:
            raise NotFoundError('Skill', slug)

        return found

    async def changed(self, skill: Skill, event: str = EVENT) -> None:
        """
        Announce a change to a skill.
        """

        await self.announce(event, {'id': skill.slug, 'scope': skill.scope, 'vault_id': skill.vault_id}, vault_id=skill.vault_id)
