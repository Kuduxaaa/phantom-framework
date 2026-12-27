"""
The executive summary of a workspace (`docs/guides/executive-summary.md`).

Figures for someone who reads the outcome, not the evidence: the risk
that is open now, how findings were opened and resolved over the last
twelve weeks, remediation progress, how much of the attack surface was
tested recently, and the scope. Every figure is computed from the workspace's
own records when asked; nothing is estimated or stored. The Markdown form
is a short document for a status update.
"""

import statistics

from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.findings.remediation import CLOSED, acceptance_active, overdue
from app.models import Finding, FindingEvent, FindingStatus, Scan, ScanStatus, Severity, Target
from app.models.research_asset import ResearchAsset
from app.services.workspace_service import WorkspaceService


WEIGHTS = {Severity.CRITICAL: 10, Severity.HIGH: 6, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}

WEEKS = 12

RECENT_DAYS = 30


class WeekRead(BaseModel):
    week:     date
    opened:   int
    resolved: int


class RiskRead(BaseModel):
    """
    Open findings by severity, a weighted score (critical 10, high 6,
    medium 3, low 1), and how many are overdue or under an accepted risk.
    """

    open:          Dict[str, int]
    score:         int
    overdue:       int
    accepted:      int


class RemediationRead(BaseModel):
    """
    Resolved against all valid findings, and the median days from a
    finding's creation to its resolution.
    """

    resolved:        int
    open:            int
    percent:         Optional[float] = None
    median_days:     Optional[float] = None


class CoverageRead(BaseModel):
    """
    Targets tested within the last 30 days, never tested, and scans
    completed in that time.
    """

    targets:       int
    tested_recent: int
    never_tested:  int
    scans_recent:  int
    assets:        int


class ScopeRead(BaseModel):
    included: int
    excluded: int


class ExecutiveSummary(BaseModel):
    workspace:        str
    generated_at: datetime
    risk:         RiskRead
    trend:        List[WeekRead]
    remediation:  RemediationRead
    coverage:     CoverageRead
    scope:        ScopeRead


def scope_counts(rules: Dict[str, Any]) -> ScopeRead:
    """
    How many rules let addresses in and keep them out, hosts and URLs.
    """

    def count(*names: str) -> int:
        return sum(len(rules.get(name) or []) for name in names)

    return ScopeRead(included=count('in', 'in_urls'), excluded=count('out', 'out_urls'))


def week_of(day: date) -> date:
    """
    The Monday of a day's week.
    """

    return day - timedelta(days=day.weekday())


def as_date(value: Optional[datetime]) -> Optional[date]:
    if value is None:
        return None

    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date()


class ExecutiveSummaryService:
    """
    Computes a workspace's executive summary.
    """

    def __init__(self, session: AsyncSession, bus):
        self.session = session
        self.bus = bus

    async def summary(self) -> ExecutiveSummary:
        workspace = await WorkspaceService(self.session, self.bus).get()
        today = date.today()

        findings = list((await self.session.execute(
            select(Finding).join(Target, Finding.target_id == Target.id)
        )).scalars())

        valid = [item for item in findings if FindingStatus(item.status) not in (FindingStatus.DUPLICATE, FindingStatus.FALSE_POSITIVE)]
        open_items = [item for item in valid if FindingStatus(item.status) not in CLOSED and FindingStatus(item.status) != FindingStatus.SUSPECTED]

        by_severity = {severity.value: 0 for severity in Severity}

        for item in open_items:
            by_severity[Severity(item.severity).value] += 1

        risk = RiskRead(
            open     = by_severity,
            score    = sum(WEIGHTS[Severity(item.severity)] for item in open_items),
            overdue  = sum(1 for item in open_items if overdue(item.status, item.remediation_due, item.risk_accepted_until, today)),
            accepted = sum(1 for item in open_items if acceptance_active(item.risk_accepted_until, today)),
        )

        resolutions = await self.resolutions([item.id for item in valid])
        trend = self.trend(valid, resolutions, datetime.now(timezone.utc).date())
        resolved = [item for item in valid if FindingStatus(item.status) == FindingStatus.RESOLVED]
        durations = [
            (resolutions[item.id] - as_date(item.created_at)).days
            for item in resolved if item.id in resolutions and item.created_at is not None
        ]

        remediation = RemediationRead(
            resolved    = len(resolved),
            open        = len(open_items),
            percent     = round(100 * len(resolved) / (len(resolved) + len(open_items)), 1) if (resolved or open_items) else None,
            median_days = float(statistics.median(durations)) if durations else None,
        )

        return ExecutiveSummary(
            workspace        = workspace.name,
            generated_at = datetime.now(timezone.utc),
            risk         = risk,
            trend        = trend,
            remediation  = remediation,
            coverage     = await self.coverage(today),
            scope        = scope_counts(workspace.scope_rules or {}),
        )

    async def resolutions(self, finding_ids: List[int]) -> Dict[int, date]:
        """
        The day each finding was last marked resolved.
        """

        if not finding_ids:
            return {}

        rows = (await self.session.execute(
            select(FindingEvent.finding_id, func.max(FindingEvent.created_at))
            .where(FindingEvent.finding_id.in_(finding_ids), FindingEvent.field == 'status', FindingEvent.after == FindingStatus.RESOLVED.value)
            .group_by(FindingEvent.finding_id)
        )).all()

        return {finding_id: as_date(at) for finding_id, at in rows if at is not None}

    @staticmethod
    def trend(findings: List[Finding], resolutions: Dict[int, date], today: date) -> List[WeekRead]:
        """
        Findings opened and resolved per week, the last twelve weeks.

        `today` must be a UTC date: `created` and a resolution day both
        come from `as_date()`, which normalizes to UTC, so a local date
        could put the current week's bucket a week off from where a
        finding made moments ago actually lands, for however many hours
        a day the server's zone runs ahead of UTC.
        """

        first = week_of(today) - timedelta(weeks=WEEKS - 1)
        weeks = {first + timedelta(weeks=index): [0, 0] for index in range(WEEKS)}

        for item in findings:
            created = as_date(item.created_at)

            if created is not None and week_of(created) in weeks:
                weeks[week_of(created)][0] += 1

        for day in resolutions.values():
            if day is not None and week_of(day) in weeks:
                weeks[week_of(day)][1] += 1

        return [WeekRead(week=week, opened=opened, resolved=resolved) for week, (opened, resolved) in weeks.items()]

    async def coverage(self, today: date) -> CoverageRead:
        since = datetime.now(timezone.utc) - timedelta(days=RECENT_DAYS)
        targets = list((await self.session.execute(select(Target))).scalars())
        recent = [item for item in targets if item.last_scanned_at is not None and as_date(item.last_scanned_at) >= since.date()]
        scans = int((await self.session.execute(
            select(func.count()).select_from(Scan).join(Target, Scan.target_id == Target.id)
            .where(Scan.status == ScanStatus.COMPLETED, Scan.completed_at >= since)
        )).scalar_one())
        assets = int((await self.session.execute(select(func.count()).select_from(ResearchAsset))).scalar_one())

        return CoverageRead(
            targets       = len(targets),
            tested_recent = len(recent),
            never_tested  = sum(1 for item in targets if item.last_scanned_at is None),
            scans_recent  = scans,
            assets        = assets,
        )


def summary_markdown(summary: ExecutiveSummary) -> str:
    """
    The summary as a short Markdown status document.
    """

    risk, fix, cover = summary.risk, summary.remediation, summary.coverage
    opened = sum(week.opened for week in summary.trend)
    closed = sum(week.resolved for week in summary.trend)
    severities = ', '.join(f'{count} {name}' for name, count in risk.open.items() if count) or 'none'

    lines = [
        f'# Executive summary: {summary.workspace}',
        '',
        f'Generated {summary.generated_at.strftime("%Y-%m-%d %H:%M UTC")} from the workspace\'s records.',
        '',
        '## Risk',
        '',
        f'- Open findings: {sum(risk.open.values())} ({severities})',
        f'- Weighted risk score: {risk.score} (critical 10, high 6, medium 3, low 1)',
        f'- Past their remediation date: {risk.overdue}',
        f'- Under an accepted risk: {risk.accepted}',
        '',
        '## Remediation',
        '',
        f'- Resolved: {fix.resolved} of {fix.resolved + fix.open}' + (f' ({fix.percent}%)' if fix.percent is not None else ''),
        f'- Median time to resolve: {fix.median_days:g} days' if fix.median_days is not None else '- Median time to resolve: no resolved findings yet',
        f'- Last {WEEKS} weeks: {opened} opened, {closed} resolved',
        '',
        '## Coverage',
        '',
        f'- Targets: {cover.targets}; tested in the last {RECENT_DAYS} days: {cover.tested_recent}; never tested: {cover.never_tested}',
        f'- Scans completed in the last {RECENT_DAYS} days: {cover.scans_recent}',
        f'- Assets in inventory: {cover.assets}',
        '',
        '## Scope',
        '',
        f'- {summary.scope.included} included and {summary.scope.excluded} excluded scope rules',
        '',
        '| Week of | Opened | Resolved |',
        '|---|---|---|',
        *[f'| {week.week.isoformat()} | {week.opened} | {week.resolved} |' for week in summary.trend],
        '',
    ]

    return '\n'.join(lines)
