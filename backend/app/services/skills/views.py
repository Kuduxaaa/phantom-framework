"""
API representations of skills and the values of a new version row.
"""

from typing import Any, Dict, List, Optional

from app.core.skills.document import SkillDocument
from app.core.skills.limits import estimate_tokens
from app.core.skills.markdown import render_file
from app.core.skills.references import distinct_references
from app.core.skills.validation import ValidationReport
from app.core.skills.vocabulary import SkillScope
from app.models import Skill, SkillUsage, SkillVersion
from app.schemas.skills import (
    FlagRead,
    IssueRead,
    ReferenceRead,
    SectionRead,
    SkillChecks,
    SkillRead,
    SkillSummary,
    UsageRead,
    ValidationRead,
    VersionRead,
    VersionSummary,
)
from app.services.skills.access import Entry


def version_values(document: SkillDocument, report: ValidationReport, actor: str, restored_from: Optional[int] = None) -> Dict[str, Any]:
    """
    The columns of a new version row from validated content.

    Args:
        document: The content.
        report: Its validation report (flags are stored).
        actor: `user` or `system`.
        restored_from: The version number a restore copied.

    Returns:
        Column values without `skill_id` and `number`.
    """

    data = document.canonical()
    texts = [text for _, text in document.texts()]

    return {
        'version':          document.version,
        'name':             document.name,
        'summary':          document.summary,
        'category':         document.category,
        'instructions':     document.instructions,
        'sections':         data['sections'],
        'checklist':        data['checklist'],
        'references':       [item.as_dict() for item in distinct_references(texts)],
        'applies_to':       data['applies_to'],
        'requires_context': data['requires_context'],
        'requires_grants':  data['requires_grants'],
        'compatible_with':  data['compatible_with'],
        'depends_on':       data['depends_on'],
        'config':           data['config'],
        'provenance':       data['provenance'],
        'flags':            [flag.as_dict() for flag in report.flags],
        'size':             len(render_file(document).encode('utf-8')),
        'checksum':         document.checksum(),
        'author':           document.provenance.author,
        'actor':            actor,
        'restored_from':    restored_from,
    }


def summary(entry: Entry) -> SkillSummary:
    """
    A skill's metadata.
    """

    document = entry.document

    return SkillSummary(
        id              = entry.skill.slug,
        scope           = entry.skill.scope,
        name            = document.name,
        summary         = document.summary,
        category        = document.category,
        version         = document.version,
        number          = entry.version.number,
        enabled         = entry.enabled,
        library_enabled = bool(entry.skill.enabled),
        read_only       = entry.skill.scope == SkillScope.BUILTIN.value,
        origin          = document.provenance.origin.value,
        author          = document.provenance.author,
        license         = document.provenance.license,
        applies_to      = document.applies_to.model_dump(mode='json'),
        requires_grants = document.requires_grants,
        checklist_count = len(document.checklist),
        sections        = [item.name for item in document.sections],
        flag_count      = len(entry.version.flags or []),
        shadows         = entry.shadows,
        updated_at      = entry.skill.updated_at or entry.skill.created_at,
    )


def read(entry: Entry, references: List[ReferenceRead], checks: SkillChecks, version_count: int) -> SkillRead:
    """
    A whole skill.
    """

    document = entry.document
    data = document.canonical()

    return SkillRead(
        **summary(entry).model_dump(),
        requires_context = data['requires_context'],
        compatible_with  = document.compatible_with,
        depends_on       = data['depends_on'],
        config           = data['config'],
        provenance       = data['provenance'],
        checklist        = data['checklist'],
        instructions     = document.instructions,
        section_bodies   = [SectionRead(name=item.name, body=item.body, tokens=estimate_tokens(item.body)) for item in document.sections],
        references       = references,
        flags            = [FlagRead(**flag) for flag in entry.version.flags or []],
        checks           = checks,
        checksum         = entry.version.checksum,
        version_count    = version_count,
    )


def version_summary(version: SkillVersion, skill: Skill) -> VersionSummary:
    """
    One version without content.
    """

    return VersionSummary(
        number        = version.number,
        version       = version.version,
        name          = version.name,
        checksum      = version.checksum,
        author        = version.author,
        actor         = version.actor,
        restored_from = version.restored_from,
        flag_count    = len(version.flags or []),
        current       = version.number == skill.current_number,
        created_at    = version.created_at,
    )


def version_read(version: SkillVersion, skill: Skill, document: SkillDocument) -> VersionRead:
    """
    One version with its content.
    """

    return VersionRead(**version_summary(version, skill).model_dump(), document=document.canonical(), markdown=render_file(document))


def validation_read(report: ValidationReport, document: Optional[SkillDocument], checks: Optional[SkillChecks] = None) -> ValidationRead:
    """
    A validation report.
    """

    return ValidationRead(
        valid    = report.valid,
        errors   = [IssueRead(**item.as_dict()) for item in report.errors],
        warnings = [IssueRead(**item.as_dict()) for item in report.warnings],
        flags    = [FlagRead(**flag.as_dict()) for flag in report.flags],
        checks   = checks,
        document = document.canonical() if document else None,
    )


def usage_read(row: SkillUsage) -> UsageRead:
    """
    One usage record.
    """

    return UsageRead(
        conversation_id = row.conversation_id,
        id              = row.slug,
        scope           = row.scope,
        number          = row.number,
        version         = row.version,
        part            = row.part,
        tokens          = row.tokens,
        actor           = row.actor,
        created_at      = row.created_at,
    )
