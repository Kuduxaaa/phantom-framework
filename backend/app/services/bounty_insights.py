"""
The researcher's cockpit over programs (`docs/guides/programs.md`):

- a program's dashboard: its engagement rules in the linked workspace, the
  scope version and its latest change, and the research done there;
- an overview of every program with a workspace: last activity, findings by
  status, report drafts and personal notes;
- personal analytics from the accounts' own data: report outcomes by the
  platform's states, duplicates, accepted reports, and the rewards the
  platform recorded.

Everything is read from what Phantom holds; nothing estimates a reward.
Amounts are only ever the ones a platform reported as earned.
"""

from collections import Counter
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.core.bounty.report_formats import category, state_key
from app.core.engagement import rules_from
from app.core.exceptions import NotFoundError
from app.models import BountyProgram, BountyScopeSnapshot, ExternalReport, Finding, ReportDraft, Target, current_workspace
from app.schemas.bounty_insights import AnalyticsRead, DashboardRead, OverviewRow
from app.services.base import BaseService
from app.services.bounty_access import user_only
from app.services.workspace_service import WorkspaceService


NOTE_PREVIEW = 160


class BountyInsightService(BaseService):
    """
    Dashboards, overview and analytics of bug bounty research.
    """

    async def findings_by_status(self) -> Dict[str, int]:
        rows = (await self.session.execute(
            select(Finding.status, func.count(Finding.id)).join(Target, Target.id == Finding.target_id).group_by(Finding.status)
        )).all()

        return {(status.value if hasattr(status, 'value') else str(status)): count for status, count in rows}

    async def drafts(self) -> Dict[str, int]:
        rows = (await self.session.execute(select(ReportDraft.status, func.count(ReportDraft.id)).group_by(ReportDraft.status))).all()

        return {status: count for status, count in rows}

    async def dashboard(self, program_id: int) -> DashboardRead:
        """
        One program's engagement, scope version and research.
        """

        user_only('Reading a program dashboard')

        program = await self.session.get(BountyProgram, program_id)

        if program is None:
            raise NotFoundError('Program', program_id)

        snapshots = (await self.session.execute(select(BountyScopeSnapshot).where(BountyScopeSnapshot.program_id == program.id).order_by(BountyScopeSnapshot.id.desc()))).scalars().all()
        changed = next((row for row in snapshots if row.diff), None)
        latest = snapshots[0] if snapshots else None
        values: Dict[str, Any] = {
            'program_id':      program.id,
            'scope_version':   len(snapshots),
            'scope_items':     program.scope_count or 0,
            'scope_fetched_at': latest.fetched_at if latest else None,
            'last_change_at':  changed.fetched_at if changed else None,
            'last_change':     {key: len((changed.diff or {}).get(key) or []) for key in ('added', 'removed', 'changed')} if changed else None,
            'pending_review':  bool(latest and program.in_use and latest.widened and latest.adopted_at is None),
            'notes':           program.notes,
        }

        if program.in_use:
            workspace = await current_workspace(self.session)

            if workspace is not None:
                rules = rules_from(workspace.engagement)
                stats = (await WorkspaceService(self.session, self.bus).read(workspace)).stats

                values.update(
                    in_use         = True,
                    active_testing = rules.active_testing,
                    paused_reason  = rules.paused_reason,
                    starts_on      = rules.starts_on,
                    ends_on        = rules.ends_on,
                    daily_budget   = rules.daily_budget,
                    targets        = stats.targets if stats else 0,
                    findings       = await self.findings_by_status(),
                    drafts         = await self.drafts(),
                    last_activity  = stats.last_activity if stats else None,
                )

        return DashboardRead(**values)

    async def overview(self) -> List[OverviewRow]:
        """
        Every program with the workspace's scope, most recent activity first.
        """

        user_only('Reading the research overview')

        programs = (await self.session.execute(select(BountyProgram).where(BountyProgram.in_use.is_(True)))).scalars().all()
        rows: List[OverviewRow] = []

        for program in programs:
            workspace = await current_workspace(self.session)

            if workspace is None:
                continue

            stats = (await WorkspaceService(self.session, self.bus).read(workspace)).stats
            notes = (program.notes or '').strip()

            rows.append(OverviewRow(
                program_id    = program.id,
                program_name  = program.name,
                provider      = program.provider,
                submissions   = program.submissions,
                last_activity = stats.last_activity if stats else None,
                findings      = await self.findings_by_status(),
                drafts        = await self.drafts(),
                notes         = (notes[:NOTE_PREVIEW] + ('…' if len(notes) > NOTE_PREVIEW else '')) or None,
            ))

        rows.sort(key=lambda row: (row.last_activity is None, -(row.last_activity.timestamp() if row.last_activity else 0)))

        return rows

    async def analytics(self, account_id: Optional[int] = None) -> AnalyticsRead:
        """
        Outcomes of the researcher's own reports and the rewards the
        platforms recorded, optionally for one account.
        """

        user_only('Reading bounty analytics')

        query = select(ExternalReport.state, ExternalReport.severity, ExternalReport.provider)


        if account_id is not None:
            query = query.where(ExternalReport.account_id == account_id)

        reports = (await self.session.execute(query)).all()
        states = Counter(state_key(state) for state, _, _ in reports)
        outcomes = Counter(category(provider, state) for state, _, provider in reports)
        severities = Counter((severity or 'unrated') for _, severity, _ in reports)

        earned_query = select(BountyProgram.name, BountyProgram.provider, BountyProgram.currency, BountyProgram.my_earned).where(BountyProgram.my_earned > 0)

        if account_id is not None:
            earned_query = earned_query.where(BountyProgram.account_id == account_id)

        earned = (await self.session.execute(earned_query.order_by(BountyProgram.my_earned.desc()))).all()
        totals: Dict[str, float] = {}

        for _, provider, currency, amount in earned:
            key = f'{provider}:{(currency or "usd").lower()}'
            totals[key] = round(totals.get(key, 0.0) + float(amount or 0), 2)

        return AnalyticsRead(
            reports    = len(reports),
            by_state   = dict(states.most_common()),
            by_severity = dict(severities.most_common()),
            by_outcome = dict(outcomes.most_common()),
            accepted   = outcomes.get('accepted', 0),
            duplicates = outcomes.get('duplicate', 0),
            earned     = [{'program': name, 'provider': provider, 'currency': (currency or 'usd').lower(), 'amount': float(amount)} for name, provider, currency, amount in earned[:20]],
            earned_totals = totals,
        )
