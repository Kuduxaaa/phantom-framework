"""
The change history of findings: which fields are tracked, the rows a
change leaves, and what duplicate groups read back from them.
"""

from typing import Any, Dict, List, Optional, Set

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import in_agent_call
from app.models import Finding, FindingEvent, FindingStatus


TRACKED = (('status', 'status'), ('severity', 'severity'), ('cvss', 'cvss_vector'), ('rationale', 'severity_rationale'), ('assignee', 'assignee'), ('confidence', 'confidence'), ('due', 'remediation_due'))


def shown(value: Any) -> Optional[str]:
    if value is None:
        return None

    return str(getattr(value, 'value', value))[:500]


def cvss_text(vector: Optional[str], score: Optional[str]) -> Optional[str]:
    if vector is None and score is None:
        return None

    return f'{score or "?"} {vector or ""}'.strip()


def history_rows(finding: Finding, changes: Dict[str, Any], asked: Optional[Set[str]] = None) -> List[FindingEvent]:
    """
    The history rows of applying `changes` to `finding`, before it is
    changed: one per tracked field whose value really changes. A due date
    that is not in `asked` was set by Phantom, not by whoever saved.
    """

    actor = 'agent' if in_agent_call() else 'user'
    rows: List[FindingEvent] = []

    for field, column in TRACKED:
        if column not in changes and not (field == 'cvss' and 'cvss_score' in changes):
            continue

        if field == 'cvss':
            before = cvss_text(finding.cvss_vector, finding.cvss_score)
            after = cvss_text(changes.get('cvss_vector', finding.cvss_vector), changes.get('cvss_score', finding.cvss_score))
        else:
            before, after = shown(getattr(finding, column)), shown(changes[column])

        if before != after:
            automatic = field == 'due' and asked is not None and column not in asked
            rows.append(FindingEvent(finding_id=finding.id, field=field, before=before, after=after, actor='phantom' if automatic else actor))

    return rows


def reference(finding_id: Optional[int]) -> Optional[str]:
    return f'#{finding_id}' if finding_id is not None else None


def duplicate_event(finding: Finding, before: Optional[str], after: Optional[str]) -> FindingEvent:
    """
    A history row for a change of what the finding duplicates.
    """

    return FindingEvent(finding_id=finding.id, field='duplicate', before=before, after=after, actor='agent' if in_agent_call() else 'user')


async def status_before_merge(session: AsyncSession, finding: Finding) -> FindingStatus:
    """
    The status the finding had when it was last marked duplicate.
    """

    before = (await session.execute(
        select(FindingEvent.before)
        .where(FindingEvent.finding_id == finding.id, FindingEvent.field == 'status', FindingEvent.after == FindingStatus.DUPLICATE.value)
        .order_by(FindingEvent.id.desc())
        .limit(1)
    )).scalar_one_or_none()

    try:
        status = FindingStatus(before) if before else FindingStatus.NEW
    except ValueError:
        status = FindingStatus.NEW

    return FindingStatus.NEW if status == FindingStatus.DUPLICATE else status


async def release_duplicates(session: AsyncSession, finding: Finding) -> List[int]:
    """
    Keep a duplicate group together when the finding it points at goes
    away: the oldest member takes its place, back in the status it had
    before the merge, and the others point at that one. Runs in the
    caller's transaction.

    Args:
        session: Database session.
        finding: The finding about to be deleted.

    Returns:
        Ids of the changed findings.
    """

    members = (await session.execute(select(Finding).where(Finding.duplicate_of_id == finding.id).order_by(Finding.id))).scalars().all()

    if not members:
        return []

    heir, *others = members
    changes = {'is_duplicate': False, 'duplicate_of_id': None, 'status': await status_before_merge(session, heir)}

    session.add_all(history_rows(heir, changes))
    session.add(duplicate_event(heir, before=reference(finding.id), after=None))

    for name, value in changes.items():
        setattr(heir, name, value)

    for member in others:
        session.add(duplicate_event(member, before=reference(finding.id), after=reference(heir.id)))
        member.duplicate_of_id = heir.id

    await session.flush()

    return [member.id for member in members]
