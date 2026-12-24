"""
Checks of a skill against the registry and the reader
(`docs/design/skills-engine.md`, "Registry" and "Safety").

- Dependencies: each must be visible in the library, enabled, and have a
  version inside its range.
- Capabilities: each must be one Phantom has; the reader's grants decide
  whether it may use it, and some capabilities stay with the user.
- Grants: `requires_grants` is informational. The engine reports which
  grants the calling agent lacks; a skill never grants anything.
- References: resolved for the reader. An object whose kind the reader
  may not read, or whose workspace it cannot reach, is reported as not
  visible and nothing else about it is told.
"""

from typing import Dict, List, Optional

from sqlalchemy import select

from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.core.bridge.refs import KIND_RESOURCES
from app.core.notes.links import LinkKind
from app.core.skills.capabilities import capability
from app.core.skills.document import SkillDocument
from app.core.skills.references import SKILL_KIND, distinct_references
from app.core.skills.semver import satisfies
from app.core.skills.vocabulary import parse_grant
from app.models import Report, ResearchFile
from app.repositories import NoteObjectRepository
from app.schemas.skills import CapabilityCheck, DependencyCheck, GrantCheck, ReferenceRead, SkillChecks
from app.services.skills.access import Entry


REFERENCE_KINDS = {'payloads': 'payload_collection', 'repeater': 'repeater_tab'}
"""
Note reference kinds named differently in the workspace kind list.
"""


def holds(resource: Resource, action: Action) -> Optional[bool]:
    """
    Whether the calling agent holds a grant; None for the user, who is
    never restricted by grants.
    """

    principal = current_principal()

    if principal is None or not principal.is_agent:
        return None

    return principal.allows(resource, action)


def dependency_checks(document: SkillDocument, visible: Dict[str, Entry]) -> List[DependencyCheck]:
    """
    The state of every dependency.
    """

    found = []

    for need in document.depends_on:
        entry = visible.get(need.id)

        if entry is None:
            status = 'missing'

        elif not satisfies(entry.version.version, need.version):
            status = 'conflict'

        else:
            status = 'ok' if entry.enabled else 'disabled'

        found.append(DependencyCheck(
            id      = need.id,
            range   = need.version,
            status  = status,
            version = entry.version.version if entry else None,
            scope   = entry.skill.scope if entry else None,
        ))

    return found


def capability_checks(document: SkillDocument) -> List[CapabilityCheck]:
    """
    Every capability named, with whether the reader may use it.
    """

    found = []

    for capability_id in document.compatible_with:
        item = capability(capability_id)

        if item is None:
            found.append(CapabilityCheck(id=capability_id, known=False))
            continue

        granted = holds(*item.grant) if item.grant else None
        principal = current_principal()

        if not item.agents and principal is not None and principal.is_agent:
            granted = False

        found.append(CapabilityCheck(id=item.id, known=True, label=item.label, grant=item.grant_label, agents=item.agents, granted=granted))

    return found


def grant_checks(document: SkillDocument) -> List[GrantCheck]:
    """
    Every grant the skill expects, with whether the reader holds it.
    """

    found = []

    for text in document.requires_grants:
        resource, action = parse_grant(text)
        granted = holds(resource, action)
        found.append(GrantCheck(grant=text, granted=True if granted is None else granted))

    return found


def checks(document: SkillDocument, visible: Dict[str, Entry]) -> SkillChecks:
    """
    Dependency, capability and grant checks of a document.

    Args:
        document: The skill content.
        visible: Effective skills of the library by id.

    Returns:
        The checks; `ok` when every dependency is satisfied.
    """

    dependencies = dependency_checks(document, visible)
    grants = grant_checks(document)

    return SkillChecks(
        ok             = all(item.status == 'ok' for item in dependencies),
        dependencies   = dependencies,
        capabilities   = capability_checks(document),
        grants         = grants,
        missing_grants = [item.grant for item in grants if not item.granted],
    )


class ReferenceResolver:
    """
    Resolves the references of a skill for the reader.
    """

    def __init__(self, session):
        self.session = session

    async def labels(self, kind: str, ids: List[int]) -> Dict[int, str]:
        """
        Labels of objects of one kind in a workspace.
        """

        if kind == 'file':
            query = select(ResearchFile.id, ResearchFile.name).where(ResearchFile.id.in_(ids), ResearchFile.trashed_at.is_(None))

            return dict((await self.session.execute(query)).all())

        if kind == 'report':
            query = select(Report.id, Report.title).where(Report.id.in_(ids))

            return dict((await self.session.execute(query)).all())

        return await NoteObjectRepository(self.session).labels(LinkKind(kind), ids)

    def visible(self, kind: str) -> bool:
        """
        Whether the reader may see objects of a kind.
        """

        resource = KIND_RESOURCES.get(REFERENCE_KINDS.get(kind, kind), Resource.WORKSPACE)

        return holds(resource, Action.READ) is not False

    async def resolve(self, document: SkillDocument, visible: Dict[str, Entry]) -> List[ReferenceRead]:
        """
        Every distinct reference of a document, resolved.

        Args:
            document: The skill content.
            visible: Effective skills of the library by id.

        Returns:
            References in first-mention order.
        """

        references = distinct_references([text for _, text in document.texts()])
        wanted: Dict[str, List[int]] = {}

        for item in references:
            if item.kind != SKILL_KIND and item.object_id is not None and self.visible(item.kind):
                wanted.setdefault(item.kind, []).append(item.object_id)

        labels = {kind: await self.labels(kind, ids) for kind, ids in wanted.items()}
        found = []

        for item in references:
            if item.kind == SKILL_KIND:
                entry = visible.get(item.id)
                found.append(ReferenceRead(kind=item.kind, id=item.id, label=entry.document.name if entry else item.alias, exists=entry is not None))

            elif item.kind in labels:
                label = labels[item.kind].get(item.object_id)
                found.append(ReferenceRead(kind=item.kind, id=item.id, label=label or item.alias, exists=label is not None))

            else:
                shown = self.visible(item.kind)
                found.append(ReferenceRead(kind=item.kind, id=item.id, label=item.alias if shown else None, exists=None, visible=shown))

        return found
