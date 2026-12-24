"""
Skill versions: history, one version, the difference between two, and
restoring an old one. Versions are immutable; a restore copies an old
version forward as a new one, with the patch number of the current
version raised.
"""

import difflib

from typing import List, Optional

from app.core.exceptions import NotFoundError
from app.core.skills.markdown import render_file
from app.core.skills.semver import Version
from app.models import Skill, SkillVersion
from app.schemas.skills import DiffRead, SkillRead, VersionRead, VersionSummary
from app.services.skills.access import document_of, refuse_agents
from app.services.skills.change_service import SkillChangeService
from app.services.skills.views import version_read, version_summary


DIFF_CONTEXT = 3


class SkillVersionService(SkillChangeService):
    """
    The history of one skill.
    """

    async def pick(self, skill: Skill, number: int) -> SkillVersion:
        """
        One version of a skill.

        Raises:
            NotFoundError: No such version.
        """

        found = await self.versions.number(skill.id, number)

        if found is None:
            raise NotFoundError('Skill version', number)

        return found

    async def history(self, slug: str, scope: Optional[str] = None) -> List[VersionSummary]:
        """
        Every version of a visible skill, newest first.
        """

        entry = await self.entry(slug, scope)

        return [version_summary(item, entry.skill) for item in await self.versions.history(entry.skill.id)]

    async def version(self, slug: str, number: int, scope: Optional[str] = None) -> VersionRead:
        """
        One version with its content and `SKILL.md`.
        """

        entry = await self.entry(slug, scope)
        found = await self.pick(entry.skill, number)

        return version_read(found, entry.skill, document_of(entry.skill, found))

    async def diff(self, slug: str, first: int, second: Optional[int] = None, scope: Optional[str] = None) -> DiffRead:
        """
        The difference between two versions (the current one by default).

        Returns:
            The changed fields and a unified diff of the `SKILL.md` texts.
        """

        entry = await self.entry(slug, scope)
        old = await self.pick(entry.skill, first)
        new = await self.pick(entry.skill, second or entry.skill.current_number)

        before = document_of(entry.skill, old)
        after = document_of(entry.skill, new)
        left, right = before.canonical(), after.canonical()

        lines = difflib.unified_diff(
            render_file(before).splitlines(keepends=True),
            render_file(after).splitlines(keepends=True),
            fromfile = f'{slug} {old.version} (#{old.number})',
            tofile   = f'{slug} {new.version} (#{new.number})',
            n        = DIFF_CONTEXT,
        )

        return DiffRead(
            from_number  = old.number,
            to_number    = new.number,
            from_version = old.version,
            to_version   = new.version,
            changed      = [key for key in left if left[key] != right[key]],
            diff         = ''.join(lines),
        )

    async def restore(self, slug: str, number: int) -> SkillRead:
        """
        Make an old version current again, as a new version.

        Raises:
            PermissionDeniedError: Called by an agent.
            InvalidStateError: The skill is built-in.
            NotFoundError: No such skill or version.
            InvalidValueError: The old content fails today's validation.
        """

        refuse_agents('skill_restore')
        await self.read_only_guard(slug)

        skill = await self.owned(slug)
        current = await self.entry(slug, skill.scope)
        old = document_of(skill, await self.pick(skill, number))

        if number == skill.current_number:
            return await self.present(current)

        document = old.model_copy(update={'version': str(Version.parse(current.document.version).bump_patch())})
        report, _ = await self.examine(document, skill.scope, current.document)

        await self.append(skill, document, report, restored_from=number)
        await self.commit()
        await self.changed(skill)

        return await self.get(slug, skill.scope)
