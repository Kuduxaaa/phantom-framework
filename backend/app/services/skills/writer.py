"""
Reviewing and storing skill content: every save, import, copy and
restore goes through here.

`review` parses and validates content, then checks it against the
registry (dependencies, references that exist in the workspace, other skills
it points at); registry findings are warnings, so a skill can be saved
before its dependencies are imported. `insert` and `append` store a new
skill or a new immutable version and move the current pointer.
"""

from typing import Any, Dict, Optional, Tuple

from app.core.exceptions import InvalidValueError
from app.core.skills.document import SkillDocument
from app.core.skills.validation import ValidationReport, check_document, parse_source
from app.core.skills.vocabulary import SkillScope
from app.models import Skill, SkillVersion
from app.schemas.skills import SkillChecks, SkillSource
from app.services.skills.access import SkillAccess
from app.services.skills.checks import ReferenceResolver, checks
from app.services.skills.views import version_values


def refuse_invalid(report: ValidationReport) -> None:
    """
    Refuse content with errors, listing everything validation found.

    Raises:
        InvalidValueError: The report has errors.
    """

    if report.valid:
        return

    raise InvalidValueError(
        f'The skill is not valid: {report.errors[0].message}',
        details = {
            'errors':   [item.as_dict() for item in report.errors],
            'warnings': [item.as_dict() for item in report.warnings],
            'flags':    [flag.as_dict() for flag in report.flags],
        },
    )


class SkillWriter(SkillAccess):
    """
    Validation against the registry and storage of versions.
    """

    async def review(
        self,
        source:   SkillSource,
        scope:    str,
        defaults: Optional[Dict[str, Any]] = None,
        previous: Optional[SkillDocument] = None,
    ) -> Tuple[Optional[SkillDocument], ValidationReport, Optional[SkillChecks]]:
        """
        Parse and validate content for a scope of a library.

        Args:
            source: Markdown or structured fields.
            scope: The scope it will be saved in.
            defaults: Values for keys the content leaves out.
            previous: The current version, for a change.

        Returns:
            (document or None, report, registry checks or None).
        """

        document, report = parse_source(source.markdown, source.document, defaults)

        if document is None:
            return None, report, None

        return document, *(await self.examine(document, scope, previous, report))

    async def examine(
        self,
        document: SkillDocument,
        scope:    str,
        previous: Optional[SkillDocument] = None,
        report:   Optional[ValidationReport] = None,
    ) -> Tuple[ValidationReport, SkillChecks]:
        """
        Validate a parsed document and check it against the registry.
        """

        report = report or ValidationReport()
        found = check_document(document, SkillScope(scope), previous)

        report.errors += found.errors
        report.warnings += found.warnings
        report.flags = found.flags

        visible = {entry.skill.slug: entry for entry in await self.entries()}
        result = checks(document, visible)

        for item in result.dependencies:
            if item.status != 'ok':
                report.warn('dependency', f'Dependency {item.id} {item.range} is {item.status}', 'depends_on')

        if report.valid:
            references = await ReferenceResolver(self.session).resolve(document, visible)

            for item in references:
                if item.exists is False:
                    report.warn('reference', f'[[{item.kind}:{item.id}]] does not resolve', 'references')

        return report, result

    async def insert(self, document: SkillDocument, report: ValidationReport, actor: str = 'user', scope: Optional[str] = None) -> Skill:
        """
        Store a new skill with its first version.

        Raises:
            InvalidValueError: The report has errors.
        """

        refuse_invalid(report)

        scope = scope or SkillScope.GLOBAL.value
        skill = Skill(slug=document.id, scope=scope, current_number=1, enabled=True)

        self.session.add(skill)
        await self.session.flush()
        self.session.add(SkillVersion(skill_id=skill.id, number=1, **version_values(document, report, actor)))
        await self.session.flush()

        return skill

    async def append(
        self,
        skill:         Skill,
        document:      SkillDocument,
        report:        ValidationReport,
        actor:         str = 'user',
        restored_from: Optional[int] = None,
    ) -> SkillVersion:
        """
        Store a new current version of a skill.

        Raises:
            InvalidValueError: The report has errors.
        """

        refuse_invalid(report)

        number = await self.versions.latest_number(skill.id) + 1
        version = SkillVersion(skill_id=skill.id, number=number, **version_values(document, report, actor, restored_from))

        self.session.add(version)
        skill.current_number = number
        await self.session.flush()

        return version
