"""
The user's changes to the skill library: create, save a new version,
copy, enable, disable and delete. Every one of them is refused inside an
agent call. Built-in skills are read-only; copy one to change it.
"""

from typing import Optional

from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError
from app.core.skills.markdown import parse_file
from app.core.skills.semver import Version
from app.core.skills.vocabulary import SkillOrigin, SkillScope
from app.core.skills.validation import ValidationReport
from app.schemas.skills import IssueRead, SkillCopy, SkillRead, SkillSource
from app.services.skills.access import DELETED_EVENT, refuse_agents
from app.services.skills.registry_service import SkillRegistryService
from app.services.skills.writer import SkillWriter, refuse_invalid


USER_PROVENANCE = {'author': 'Local user', 'origin': SkillOrigin.USER.value, 'license': 'NOASSERTION'}
"""
Provenance of a skill the user writes without stating one.
"""


def declares_version(source: SkillSource) -> bool:
    """
    Whether content states its version (rather than taking the default).
    """

    return 'version' in (parse_file(source.markdown) if source.markdown is not None else (source.document or {}))


def with_warnings(skill: SkillRead, report: ValidationReport) -> SkillRead:
    """
    A saved skill with the warnings its save produced.
    """

    return skill.model_copy(update={'warnings': [IssueRead(**item.as_dict()) for item in report.warnings]})


class SkillChangeService(SkillWriter, SkillRegistryService):
    """
    Changes to the skills of the library's own scope.
    """

    async def create(self, source: SkillSource, defaults: Optional[dict] = None) -> SkillRead:
        """
        Create a skill in the library's own scope.

        Args:
            source: Content.
            defaults: Values for keys the content leaves out; the user's
                provenance by default.

        Raises:
            PermissionDeniedError: Called by an agent.
            ConflictError: The id is taken in that scope.
            InvalidValueError: The content is not valid.
        """

        refuse_agents('skill_create')
        await self.open()

        document, report, _ = await self.review(source, SkillScope.GLOBAL.value, {'provenance': USER_PROVENANCE} if defaults is None else defaults)
        refuse_invalid(report)

        if await self.skills.find(SkillScope.GLOBAL.value, document.id):
            raise ConflictError(f'A skill with id {document.id} already exists here', details={'id': document.id})

        skill = await self.insert(document, report)

        await self.commit()
        await self.changed(skill)

        return with_warnings(await self.get(skill.slug, SkillScope.GLOBAL.value), report)

    async def save(self, slug: str, source: SkillSource) -> SkillRead:
        """
        Save content as a new version of a skill of the library's scope.

        A missing version is the current one with its patch number
        raised; a version given must be greater than the current one.
        Saving unchanged content adds no version, unless it states a new
        version.

        Raises:
            PermissionDeniedError: Called by an agent.
            InvalidStateError: The id is a built-in skill (read-only).
            NotFoundError: No such skill in the library's scope.
            ConflictError: The version is not greater than the current one.
            InvalidValueError: The content is not valid, or its id differs.
        """

        refuse_agents('skill_update')
        await self.read_only_guard(slug)

        skill = await self.owned(slug)
        current = await self.entry(slug, skill.scope)
        defaults = {'id': slug, 'version': str(Version.parse(current.document.version).bump_patch())}
        document, report, _ = await self.review(source, skill.scope, defaults, current.document)

        refuse_invalid(report)

        if document.id != slug:
            raise InvalidValueError('The id of a skill cannot change; copy it under a new id', details={'field': 'id', 'id': slug})

        same = document.model_copy(update={'version': current.document.version}).checksum() == current.version.checksum

        if same and (document.version == current.document.version or not declares_version(source)):
            return await self.present(current)

        if Version.parse(document.version) <= Version.parse(current.document.version):
            raise ConflictError(
                f'The version must be greater than {current.document.version}',
                details = {'field': 'version', 'current': current.document.version},
            )

        await self.append(skill, document, report)
        await self.commit()
        await self.changed(skill)

        return with_warnings(await self.get(slug, skill.scope), report)

    async def read_only_guard(self, slug: str) -> None:
        """
        Refuse a change to an id only a built-in skill has here.

        Raises:
            InvalidStateError: Built-in skills are read-only.
        """

        await self.open()

        if await self.skills.find(SkillScope.GLOBAL.value, slug) is None and await self.skills.find(SkillScope.BUILTIN.value, slug):
            raise InvalidStateError('Built-in skills are read-only; copy the skill to change it', details={'id': slug})

    async def copy(self, slug: str, payload: SkillCopy) -> SkillRead:
        """
        Copy a visible skill into the library's own scope, keeping its
        author, license and attribution.

        Raises:
            PermissionDeniedError: Called by an agent.
            ConflictError: The new id is taken in that scope.
        """

        refuse_agents('skill_copy')

        source = await self.entry(slug, payload.scope)
        target = payload.id or slug

        if await self.skills.find(SkillScope.GLOBAL.value, target):
            raise ConflictError(f'A skill with id {target} already exists here', details={'id': target})

        provenance = source.document.provenance.model_copy(update={
            'origin':  SkillOrigin.USER,
            'changes': f'Copied from the {source.skill.scope} skill {slug} {source.document.version}.',
        })
        document = source.document.model_copy(update={'id': target, 'provenance': provenance})
        report, _ = await self.examine(document, SkillScope.GLOBAL.value)
        skill = await self.insert(document, report)

        await self.commit()
        await self.changed(skill)

        return with_warnings(await self.get(target, SkillScope.GLOBAL.value), report)

    async def set_enabled(self, slug: str, enabled: bool, scope: Optional[str] = None) -> SkillRead:
        """
        Turn a skill on or off.

        Raises:
            PermissionDeniedError: Called by an agent.
            NotFoundError: No such skill.
        """

        refuse_agents('skill_enable' if enabled else 'skill_disable')

        entry = await self.entry(slug, scope)
        entry.skill.enabled = enabled

        await self.commit()
        await self.changed(entry.skill)

        return await self.get(slug, entry.skill.scope)

    async def delete(self, slug: str) -> None:
        """
        Delete a skill of the library's own scope with its versions.
        Usage records keep the id and version they were made with.

        Raises:
            PermissionDeniedError: Called by an agent.
            InvalidStateError: The id is a built-in skill.
            NotFoundError: No such skill in the library's scope.
        """

        refuse_agents('skill_delete')
        await self.read_only_guard(slug)

        skill = await self.owned(slug)

        await self.session.delete(skill)
        await self.commit()
        await self.changed(skill, DELETED_EVENT)
