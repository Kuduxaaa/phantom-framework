"""
The built-in skill collection (`docs/design/skills-engine.md`, "Built-in
collection").

Built-in skills are `SKILL.md` files in `app/skills/builtin`, shipped
with Phantom and read-only in the registry. At startup each file is
validated like an import; a new file becomes a skill, a changed file a
new version, and an unchanged file nothing. The user's on/off switch is
never touched. A skill whose file is gone is removed, but only when the
directory held at least one valid file, so a missing directory never
empties the collection. A file that fails validation is logged and
skipped; it never stops the workstation.

A database without the skill tables (a migration not applied yet) is
logged and skipped too, so a running backend that reloads new code does
not break.
"""

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.skills.validation import check_document, parse_source
from app.core.skills.vocabulary import SkillScope
from app.services.skills.writer import SkillWriter
from app.utils.logger import logger


BUILTIN_DIR = Path(__file__).resolve().parents[2] / 'skills' / 'builtin'

PATTERN = '*.md'


@dataclass
class SeedResult:
    """
    What a sync did.

    Attributes:
        created: New built-in skills.
        updated: Built-in skills that got a new version.
        unchanged: Built-in skills already current.
        removed: Built-in skills whose file is gone.
        failed: Files that did not validate, with the first error.
    """

    created:   List[str] = field(default_factory=list)
    updated:   List[str] = field(default_factory=list)
    unchanged: List[str] = field(default_factory=list)
    removed:   List[str] = field(default_factory=list)
    failed:    List[str] = field(default_factory=list)


class BuiltinSkillSeeder(SkillWriter):
    """
    Brings the built-in skills of the database in line with the files.
    """

    async def sync(self, directory: Path = BUILTIN_DIR) -> SeedResult:
        """
        Sync every built-in skill file.

        Args:
            directory: Directory of `SKILL.md` files.

        Returns:
            What changed.
        """

        result = SeedResult()
        existing = await self.skills.builtin_slugs()
        seen = set()

        for path in sorted(directory.glob(PATTERN)) if directory.is_dir() else []:
            document, report = parse_source(path.read_text(encoding='utf-8'))
            report = check_document(document, SkillScope.BUILTIN) if document is not None else report

            if not report.valid or document.id in seen:
                result.failed.append(f'{path.name}: {report.errors[0].message if report.errors else "duplicate id"}')
                continue

            seen.add(document.id)
            skill = existing.get(document.id)

            if skill is None:
                await self.insert(document, report, actor='system', scope=SkillScope.BUILTIN.value)
                result.created.append(document.id)
                continue

            current = await self.versions.number(skill.id, skill.current_number)

            if current is not None and current.checksum == document.checksum():
                result.unchanged.append(document.id)
                continue

            await self.append(skill, document, report, actor='system')
            result.updated.append(document.id)

        if seen:
            for slug, skill in existing.items():
                if slug not in seen:
                    await self.session.delete(skill)
                    result.removed.append(slug)

        await self.commit()

        return result


async def sync_builtin_skills(session_factory: async_sessionmaker[AsyncSession], bus: EventBus, directory: Optional[Path] = None) -> Optional[SeedResult]:
    """
    Sync the built-in skills at startup, never failing the startup.

    Args:
        session_factory: Database session factory.
        bus: Event bus.
        directory: Directory of the files (the shipped collection by default).

    Returns:
        What changed, or None when the skill tables do not exist yet.
    """

    try:
        async with session_factory() as session:
            result = await BuiltinSkillSeeder(session, bus).sync(directory or BUILTIN_DIR)

    except (OperationalError, ProgrammingError) as error:
        logger.warning('Built-in skills not synced (apply the skills migration): %s', str(error).splitlines()[0])

        return None

    for line in result.failed:
        logger.warning('Built-in skill skipped: %s', line)

    logger.info(
        'Synced built-in skills: %d new, %d updated, %d unchanged, %d removed',
        len(result.created), len(result.updated), len(result.unchanged), len(result.removed),
    )

    return result
