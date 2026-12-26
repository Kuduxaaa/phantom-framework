"""
The regression gate a pipeline asks before it ships
(`docs/guides/ci.md`).

It answers whether a workspace passes: no finding was reopened (a resolved
finding a retest showed is back), no open finding is at or above the
severity the pipeline fails on, and, when asked, nothing is overdue and no
open finding names a CVE known to be exploited (from the local CVE
library; without it that question is refused, not passed). The
answer lists every reason, so the failing step says why. Suspected,
duplicate, false-positive and won't-fix findings never fail the gate,
nor does a finding under an accepted risk.
"""

import re

from datetime import date
from typing import AbstractSet, List, Optional, Set

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.findings.remediation import CLOSED, acceptance_active, overdue
from app.models import Finding, FindingStatus, Severity, Target
from app.services.workspace_service import WorkspaceService


RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


CVE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)


def cves_of(finding: Finding) -> Set[str]:
    """
    The CVE a finding names; for a vulnerable package, which can have
    many, those its advisories name.
    """

    package = finding.description or '' if (finding.affected_url or '').startswith('pkg:') else ''

    return {name.upper() for name in [*CVE.findall(package), *filter(None, [finding.cve_id])]}


class GateFinding(BaseModel):
    id:       int
    title:    str
    severity: str
    status:   str


class GateResult(BaseModel):
    """
    `passed` false when any reason holds; `reasons` says which.
    """

    passed:    bool
    reasons:   List[str]
    reopened:  List[GateFinding]
    blocking:  List[GateFinding]
    exploited: List[GateFinding]
    overdue:   int


class RegressionGate:
    def __init__(self, session: AsyncSession, bus):
        self.session = session
        self.bus = bus

    async def check(self, fail_on: Optional[Severity], fail_on_overdue: bool, exploited_cves: AbstractSet[str] = frozenset()) -> GateResult:
        await WorkspaceService(self.session, self.bus).get()
        today = date.today()

        rows = list((await self.session.execute(
            select(Finding).join(Target, Finding.target_id == Target.id).order_by(Finding.id)
        )).scalars())

        live = [
            item for item in rows
            if FindingStatus(item.status) not in CLOSED and FindingStatus(item.status) != FindingStatus.SUSPECTED
            and not acceptance_active(item.risk_accepted_until, today)
        ]

        def read(item: Finding) -> GateFinding:
            return GateFinding(id=item.id, title=item.title, severity=Severity(item.severity).value, status=FindingStatus(item.status).value)

        reopened = [read(item) for item in live if FindingStatus(item.status) == FindingStatus.REOPENED]
        blocking = [read(item) for item in live if fail_on is not None and RANK[Severity(item.severity)] >= RANK[fail_on]]
        exploited = [read(item) for item in live if cves_of(item) & exploited_cves]
        late = sum(1 for item in live if overdue(item.status, item.remediation_due, item.risk_accepted_until, today))

        reasons = []

        if reopened:
            reasons.append(f'{len(reopened)} finding(s) reopened')

        if blocking:
            reasons.append(f'{len(blocking)} open finding(s) at {fail_on.value} or above')

        if exploited:
            reasons.append(f'{len(exploited)} open finding(s) with a known exploited CVE')

        if fail_on_overdue and late:
            reasons.append(f'{late} finding(s) past their remediation date')

        return GateResult(passed=not reasons, reasons=reasons, reopened=reopened, blocking=blocking, exploited=exploited, overdue=late)
