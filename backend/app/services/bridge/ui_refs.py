"""
Resolve the object of an interface action
(`docs/agents/ui-control.md`, "What an agent can open").

An object that does not exist is reported as `not_found`. The label
shown in the user's toast is short and has credentials masked.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.core.redaction import redact_text
from app.models import Comparison, Finding, Note, ProxyFlow, RepeaterTab, Report, ReportSection, ResearchAsset, Target


LABEL_LIMIT = 80

KIND_NAMES: Dict[str, str] = {
    'flow':           'request',
    'note':           'note',
    'finding':        'finding',
    'report':         'report',
    'report_section': 'report section',
    'comparison':     'comparison',
    'repeater_tab':   'Repeater tab',
    'asset':          'asset',
}


@dataclass(frozen=True)
class Resolved:
    """
    An object the interface can open.

    Attributes:
        kind: Reference kind.
        id: Object id.
        label: Short, masked label for the user's toast.
        extra: What the interface needs to route to it (a section's report).
    """

    kind:  str
    id:    int
    label: str
    extra: Dict[str, Any] = field(default_factory=dict)

    def payload(self) -> Dict[str, Any]:
        """
        The reference as sent to the interface.
        """

        return {'kind': self.kind, 'id': self.id, 'label': self.label, **self.extra}


def short(text: Optional[str]) -> str:
    """
    A label bounded in length with credentials masked.
    """

    value = redact_text(' '.join((text or '').split()))

    return value if len(value) <= LABEL_LIMIT else value[:LABEL_LIMIT - 1] + '…'


async def row(session: AsyncSession, kind: str, object_id: int) -> Optional[Tuple[str, Dict[str, Any]]]:
    """
    (label, extra) of one object, or None when it does not exist.
    """

    if kind == 'flow':
        found = (await session.execute(select(ProxyFlow.method, ProxyFlow.host, ProxyFlow.path).where(ProxyFlow.id == object_id))).first()

        return (f'{found[0]} {found[1]}{found[2]}', {}) if found else None

    if kind == 'finding':
        found = (await session.execute(select(Finding.title).join(Target, Target.id == Finding.target_id).where(Finding.id == object_id))).first()

        return (found[0], {}) if found else None

    if kind == 'report_section':
        query = select(ReportSection.title, ReportSection.report_id).join(Report, Report.id == ReportSection.report_id)
        found = (await session.execute(query.where(ReportSection.id == object_id))).first()

        return (found[0], {'report_id': found[1]}) if found else None

    model, label = {
        'note':         (Note, Note.title),
        'report':       (Report, Report.title),
        'comparison':   (Comparison, Comparison.title),
        'repeater_tab': (RepeaterTab, RepeaterTab.name),
        'asset':        (ResearchAsset, ResearchAsset.value),
    }[kind]

    found = (await session.execute(select(label).where(model.id == object_id))).first()

    return (found[0] or f'{KIND_NAMES[kind]} {object_id}', {}) if found else None


async def resolve(session: AsyncSession, kind: str, object_id: int) -> Resolved:
    """
    The object of an action.

    Raises:
        NotFoundError: Unknown object.
    """

    found = await row(session, kind, object_id)

    if found is None:
        raise NotFoundError(KIND_NAMES[kind].capitalize(), object_id)

    return Resolved(kind, object_id, short(found[0]), found[1])
