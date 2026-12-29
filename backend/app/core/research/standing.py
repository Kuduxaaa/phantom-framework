"""
How far each finding of a scan is shown, in words for the research.

A scan's findings are not equally sure. A detector's match is an
observation, a tentative one is a lead, a proof that was repeated and
checked is a result, and what the user dismissed is none of these. A brief
that calls them all confirmed has the model build on what nobody showed.
"""

from typing import Any, Collection, List, Optional, Sequence

from app.core.findings.remediation import CLOSED
from app.core.reports.severity import rank
from app.core.research.surface import bullets, distance
from app.models.finding import FindingStatus


JUDGED = frozenset({FindingStatus.VALIDATED, FindingStatus.REPORTED, FindingStatus.ACCEPTED})

LEGEND = (
    'proven: the research repeated and checked it. validated: somebody looked at it and agreed. detected: a check matched and nobody verified it. '
    'lead: it may be nothing. dismissed: not a problem here, do not report it again.'
)


def standing(finding: Any, proven: Collection[int]) -> str:
    """
    One word for how far a finding is shown.

    Args:
        proven: Ids of the findings a research proof stands behind.
    """

    if finding.status == FindingStatus.RESOLVED:
        return 'marked fixed'

    if finding.status in CLOSED:
        return 'dismissed'

    if finding.status in JUDGED:
        return 'validated'

    if finding.id in proven:
        return 'proven, with something left open' if finding.confidence == 'tentative' else 'proven'

    return 'lead' if finding.status == FindingStatus.SUSPECTED or finding.confidence == 'tentative' else 'detected'


def findings_text(findings: Sequence[Any], proven: Collection[int], most: int, address: Optional[str] = None) -> str:
    """
    The findings with their standing: those near the address first, then
    the worst.
    """

    def order(row: Any) -> Any:
        far = distance(row.affected_url or '', address) if address else None

        return 9 if far is None else far, row.status in CLOSED, rank(row.severity.value), row.id

    rows = sorted(findings, key=order)
    lines: List[str] = [f'finding {row.id} [{standing(row, proven)}]: {row.title} ({row.severity.value}) {row.affected_url or ""}'.rstrip() for row in rows[:most]]

    if len(rows) > most:
        lines.append(f'and {len(rows) - most} more; finding_list has them')

    return bullets(lines) or '- none'
