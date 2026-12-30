"""
Scans run by private execution environments
(`docs/guides/execution-environments.md`).

A scan started in an environment waits queued until that environment's
worker claims it; the local runner never picks it up. The claim is the
same atomic queued -> running update the runner uses, so a scan runs
once. While it runs, the scan has the runner's in-memory state, so the
interface shows its log and progress, a user cancel or the emergency
stop reaches it (the worker learns it on its next report), and findings
are recorded through the same service as local scans. Requests count
against the workspace's engagement rules through leases: the worker asks for
a batch before sending, each request in it was admitted by the same gate
as local scans, and unused ones are given back at the end. A worker that
stops reporting for `STALE_SECONDS` has its scan ended by a background
job, whether or not any worker ever asks again.
"""

import time

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.engagement import EngagementRules, rules_from
from app.core.events import EventBus
from app.core.scope import extract_host
from app.engines import FindingReport
from app.models import ExecutionEnvironment, Scan, ScanStatus, TargetStatus, current_workspace
from app.repositories import ScanRepository
from app.repositories.reach import scan_policy
from app.runtime.scan_runner import STORED_LOG_LIMIT, RunState, ScanRunner
from app.schemas.execution_environment import WorkerClaim, WorkerComplete, WorkerFinding, WorkerLeaseRead
from app.services.scan_notices import notice_scan
from app.utils.logger import logger


STALE_SECONDS = 300.0

SWEEP_SECONDS = 30.0


@dataclass
class RemoteRun:
    """
    A scan a worker claimed.
    """

    environment_id: int
    state:          RunState
    rules:          EngagementRules
    target_id:      int
    seen:           float


class RemoteScans:
    """
    The server side of the worker protocol.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, runner: ScanRunner):
        self._session_factory = session_factory
        self._bus = bus
        self._runner = runner
        self._runs: Dict[int, RemoteRun] = {}

    def run_of(self, environment: ExecutionEnvironment, scan_id: int) -> Optional[RemoteRun]:
        """
        The environment's own running scan, refreshed as alive.
        """

        run = self._runs.get(scan_id)

        if run is None or run.environment_id != environment.id:
            return None

        run.seen = time.monotonic()

        return run

    async def sweep(self) -> None:
        """
        End scans whose worker stopped reporting: cancelled when the user
        asked for that meanwhile, failed otherwise. One that cannot be
        stored now is tried again on the next sweep.
        """

        now = time.monotonic()

        for scan_id, run in list(self._runs.items()):
            if now - run.seen > STALE_SECONDS:
                try:
                    await self.finish(run, WorkerComplete(status='failed', error='The execution environment stopped reporting'))

                except Exception:
                    logger.exception('Could not end scan %d of a silent worker', scan_id)
                    self._runs[scan_id] = run
                    self._runner._states[scan_id] = run.state

    async def claim(self, environment: ExecutionEnvironment) -> Optional[WorkerClaim]:
        """
        The oldest queued scan of this environment, now running, or None.
        """

        async with self._session_factory() as session:
            queued = (await session.execute(
                select(Scan.id).where(Scan.environment_id == environment.id, Scan.status == ScanStatus.QUEUED).order_by(Scan.id).limit(1)
            )).scalar_one_or_none()

            if queued is None:
                return None

            claimed = await session.execute(
                update(Scan).where(Scan.id == queued, Scan.status == ScanStatus.QUEUED).values(status=ScanStatus.RUNNING, started_at=datetime.now(timezone.utc))
            )
            await session.commit()

            if claimed.rowcount == 0:
                return None

            scan = await ScanRepository(session).get_with_target(queued)
            workspace = await current_workspace(session)
            state = RunState(scan_id=scan.id)
            run = RemoteRun(environment.id, state, rules_from(workspace.engagement), scan.target_id, time.monotonic())

            self._runner._states[scan.id] = state
            self._runs[scan.id] = run

            engagement = self._runner.engagement

            if engagement is not None:
                await engagement.prime(run.rules)

            config = dict(scan.config or {})
            config['engines'] = [name for name in config.get('engines', []) if name != 'research'] or ['crawler']
            signatures = await self._runner._prepare_signatures(session, config, state) if 'signature' in config.get('engines', []) else []

            await self._runner._announce_scan(scan)
            await self._runner._log(state, 'info', f'Claimed by {environment.name}')

            return WorkerClaim(
                scan_id    = scan.id,
                base_url   = config.get('url', ''),
                config     = config,
                scope      = workspace.effective_scope if workspace.scope_enabled else {'in': list(scan_policy(workspace.scope, extract_host(config.get('url', ''))).include), 'out': []},
                networks   = list(environment.networks or []),
                signatures = signatures,
            )

    async def log(self, run: RemoteRun, level: str, text: str) -> None:
        await self._runner._log(run.state, level, text)

    async def progress(self, run: RemoteRun, stage: str, done: int, total: int) -> None:
        await self._runner._progress(run.state, stage, done, total)

    async def finding(self, run: RemoteRun, finding: WorkerFinding) -> None:
        await self._runner._record_finding(run.state, run.target_id, FindingReport(**finding.model_dump()))

    def lease(self, run: RemoteRun, count: int) -> WorkerLeaseRead:
        """
        Admit up to `count` requests through the engagement gate.
        """

        if run.state.cancel_requested:
            return WorkerLeaseRead(granted=0, refused='The scan was cancelled', cancelled=True)

        engagement = self._runner.engagement

        if engagement is None:
            return WorkerLeaseRead(granted=count)

        granted = 0
        refused = None

        while granted < count:
            refusal = engagement.admit(run.rules)

            if refusal is not None:
                refused = refusal.message
                break

            granted += 1

        return WorkerLeaseRead(granted=granted, refused=refused)

    async def finish(self, run: RemoteRun, outcome: WorkerComplete) -> None:
        """
        Record how the scan ended and give back unused requests.
        """

        state = run.state
        self._runs.pop(state.scan_id, None)
        self._runner._states.pop(state.scan_id, None)

        engagement = self._runner.engagement

        if engagement is not None and outcome.unused:
            engagement.release(run.rules, outcome.unused)

        async with self._session_factory() as session:
            scan = await ScanRepository(session).get_with_target(state.scan_id)

            if scan is None or scan.status not in (ScanStatus.RUNNING, ScanStatus.QUEUED):
                return

            target = scan.target

            if state.cancel_requested or outcome.status == 'cancelled':
                scan.cancel()

            elif outcome.status == 'failed':
                scan.fail(outcome.error or 'The execution environment reported a failure')

            else:
                scan.complete()

            summary: Dict[str, Any] = {key: value for key, value in outcome.summary.items() if key not in ('log', 'observed')}
            if state.signature_preparation:
                summary['signature_preparation'] = state.signature_preparation
            summary['log'] = list(state.log)[-STORED_LOG_LIMIT:]
            summary['observed'] = state.observed
            scan.result_summary = summary
            scan.findings_count = state.findings
            target.last_scanned_at = datetime.now(timezone.utc)

            if state.findings and target.status == TargetStatus.ACTIVE:
                target.status = TargetStatus.VULNERABLE

            await session.commit()
            await self._runner._announce_scan(scan)
            await self._runner._announce_target(session, target)
            await notice_scan(session, self._bus, scan, target.identifier, state.observed, state.findings)

    def counts(self) -> Dict[int, int]:
        """
        Running scans per environment.
        """

        found: Dict[int, int] = {}

        for run in self._runs.values():
            found[run.environment_id] = found.get(run.environment_id, 0) + 1

        return found
