"""
The autopilot executor (`docs/guides/autopilot.md`).

A run drives one scan (crawler, signatures and, when a model is
connected, the research stage) and watches it to the end. Once
the scan finishes, the run sorts what it found into proven and still
tentative, and writes both into a report: proven findings get a section
each, tentative ones a line in Limitations, so nothing proven and nothing
merely suspected are told apart.

The user's goal is told to the research as soon as it is reachable, and
again whenever `AutopilotService.redirect` changes it while the run
goes: the run's own `goal_applied` flag drops back to false on a
redirect, so the same best-effort retry that told it the first goal
tells it the new one, and the report's own "Goal" line reflects the
latest value once the run ends.

A run left going by a previous process is marked stopped, the same as a
scan or a recon run left running.
"""

import asyncio
import contextvars

from datetime import date, datetime, timezone
from typing import Any, List, Optional

from app.core.events import Event, EventBus
from app.core.exceptions import InvalidStateError
from app.models import (
    AutopilotRun,
    AutopilotStage,
    AutopilotStatus,
    FindingStatus,
    Scan,
    ScanStatus,
    Target,
)
from app.repositories import AutopilotRunRepository, FindingFilter
from app.schemas.autopilot import AutopilotRead
from app.schemas.reports import ReportCreate, ReportMeta
from app.schemas.reports.section import SectionUpdate
from app.core.reports.kinds import ReportTemplate
from app.services.finding_service import FindingService
from app.services.reports.facade import ReportServices
from app.services.scan_research import ScanResearchService
from app.utils.logger import logger


EVENT = 'autopilot.updated'

RESTART_REASON = 'Interrupted: the workstation restarted while the run was going'

POLL_INTERVAL = 3.0

PROVEN_CONFIDENCE = ('firm', 'certain')

EXCLUDED_STATUSES = (FindingStatus.SUSPECTED, FindingStatus.DUPLICATE, FindingStatus.FALSE_POSITIVE)


def proven(finding: Any) -> bool:
    """
    Whether a finding is settled enough to go straight into the report:
    not merely a lead and not already rejected or merged away.
    """

    return finding.status not in EXCLUDED_STATUSES and finding.confidence in PROVEN_CONFIDENCE


class Run:
    """
    One run being carried out.
    """

    def __init__(self, runtime: 'AutopilotRuntime', run_id: int):
        self.runtime = runtime
        self.id = run_id
        self.reason: Optional[str] = None
        self.task: Optional[asyncio.Task] = None
        self.lock = asyncio.Lock()

    async def main(self) -> None:
        try:
            async with self.runtime.sessions() as session:
                run = await session.get(AutopilotRun, self.id)

                if run is None or run.status not in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
                    return

                target_id, scan_id = run.target_id, run.scan_id

            goal = await self.watch_scan(scan_id)
            findings = await self.verify(scan_id)
            await self.build_report(target_id, scan_id, goal, findings)
            await self.finish(AutopilotStatus.COMPLETED)

        except asyncio.CancelledError:
            await self.finish(
                AutopilotStatus.STOPPED,
                {'shutdown': RESTART_REASON}.get(self.reason or '', self.reason or 'Stopped by the user'),
            )

        except Exception as error:
            logger.exception('Autopilot run %d failed', self.id)
            await self.finish(AutopilotStatus.FAILED, f'{type(error).__name__}: {error}'[:500])

    async def watch_scan(self, scan_id: int) -> Optional[str]:
        """
        Wait for the scan to finish, telling its research the run's
        current goal whenever it is not yet told — once at the start,
        and again whenever the user redirects the run to a new goal
        while it goes. Raises on a scan that failed or was cancelled.

        Returns:
            The goal as last known once the scan completed.
        """

        async with self.runtime.sessions() as session:
            scan = await session.get(Scan, scan_id)
            research_enabled = scan is not None and 'research' in (scan.config or {}).get('engines', [])

        goal: Optional[str] = None

        while True:
            async with self.runtime.sessions() as session:
                run = await session.get(AutopilotRun, self.id)

                if run is None or run.status == AutopilotStatus.STOPPED.value:
                    raise asyncio.CancelledError()

                scan = await session.get(Scan, scan_id)
                goal, goal_applied = run.goal, run.goal_applied

            if scan is None:
                raise RuntimeError('The scan this run drives was deleted')

            if goal and research_enabled and not goal_applied and await self.apply_goal(scan_id, goal):
                await self.patch(goal_applied=True)
                await self.note(AutopilotStage.SCAN, f'Told the research: {goal}'[:500])

            if scan.status == ScanStatus.COMPLETED:
                return goal

            if scan.status == ScanStatus.FAILED:
                raise RuntimeError(f'The scan failed: {scan.error_message or "no reason recorded"}')

            if scan.status == ScanStatus.CANCELLED:
                self.reason = self.reason or 'The scan was cancelled'

                raise asyncio.CancelledError()

            await asyncio.sleep(self.runtime.poll_interval)

    async def apply_goal(self, scan_id: int, goal: str) -> bool:
        """
        Best-effort: tell the running research the goal. The research
        only exists once the scan reaches that stage, so this is tried
        again on every tick until it is told, the scan ends, or the user
        stops the run.
        """

        try:
            async with self.runtime.sessions() as session:
                await ScanResearchService(session, self.runtime.bus, self.runtime.runner, self.runtime.registry).say(scan_id, goal)
                await session.commit()

            return True

        except InvalidStateError:
            return False

        except Exception:
            logger.exception('Autopilot run %d could not tell its research the goal', self.id)

            return False

    async def verify(self, scan_id: int) -> List[Any]:
        """
        What the scan found, read back once it is over.
        """

        async with self.runtime.sessions() as session:
            findings = await FindingService(session, self.runtime.bus).list(FindingFilter(scan_id=scan_id))

        settled = [finding for finding in findings if proven(finding)]
        tentative = [finding for finding in findings if finding not in settled]

        await self.patch(
            stage   = AutopilotStage.VERIFY.value,
            summary = {
                'findings_total':     len(findings),
                'findings_proven':    len(settled),
                'findings_tentative': len(tentative),
                'checks_skipped':     [f'{finding.title} at {finding.affected_url or "-"}' for finding in tentative][:50],
            },
        )
        await self.note(AutopilotStage.VERIFY, f'{len(settled)} of {len(findings)} finding(s) proven; the rest need independent verification' if findings else 'The scan found nothing to report')

        return findings

    async def build_report(self, target_id: int, scan_id: int, goal: Optional[str], findings: List[Any]) -> None:
        """
        Write what was proven, and what was not, into one report.
        """

        settled = [finding for finding in findings if proven(finding)]
        tentative = [finding for finding in findings if finding not in settled]

        async with self.runtime.sessions() as session:
            target = await session.get(Target, target_id)
            run = await session.get(AutopilotRun, self.id)
            name = target.identifier if target is not None else f'target #{target_id}'
            started = run.started_at.date() if run is not None and run.started_at is not None else date.today()

            services = ReportServices(session, self.runtime.bus)
            report = await services.reports.create(ReportCreate(
                title    = f'Autopilot assessment of {name}',
                template = ReportTemplate.PENTEST,
                finding_ids = [finding.id for finding in settled][:200],
                meta = ReportMeta(client=name, tester='Phantom Autopilot', start_date=started, end_date=date.today(), version='1.0'),
            ))

            lines = [f'**Goal:** {goal}', ''] if goal else []
            lines.append(
                f'Autopilot reviewed {name} on its own and proved {len(settled)} finding(s), included above.'
                if settled else
                f'Autopilot reviewed {name} on its own and proved nothing worth reporting.'
            )

            if tentative:
                lines.append('')
                lines.append(f'{len(tentative)} more lead(s) were seen but not independently confirmed, so they are left out of the findings above and need a closer look by hand:')

                for finding in tentative[:50]:
                    lines.append(f'- {finding.title} at {finding.affected_url or "-"} ({finding.confidence}, {finding.status.value})')

                if len(tentative) > 50:
                    lines.append(f'- and {len(tentative) - 50} more')

            limitations = next((section for section in report.sections if section.kind == 'limitations'), None)

            if limitations is not None:
                body = (limitations.body or '').rstrip()
                await services.sections.change(report.id, limitations.id, SectionUpdate(body=(f'{body}\n\n' if body else '') + '\n'.join(lines)))

            await session.commit()

        await self.patch(report_id=report.id, stage=AutopilotStage.REPORT.value)
        await self.note(AutopilotStage.REPORT, f'Wrote report #{report.id}')

    async def note(self, stage: AutopilotStage, message: str) -> None:
        """
        Add one line to the run's timeline, for a user watching it live.
        """

        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(AutopilotRun, self.id)

            if run is None:
                return

            run.stage = stage.value
            run.timeline = [*(run.timeline or []), {'ts': datetime.now(timezone.utc).isoformat(), 'stage': stage.value, 'message': message[:500]}]

            await session.commit()

        await self.runtime.announce(self.id)

    async def patch(self, **fields: Any) -> None:
        """
        Set fields on the run directly, without a timeline line.
        """

        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(AutopilotRun, self.id)

            if run is None:
                return

            for key, value in fields.items():
                setattr(run, key, value)

            await session.commit()

        await self.runtime.announce(self.id)

    async def finish(self, status: AutopilotStatus, error: Optional[str] = None) -> None:
        async with self.lock, self.runtime.sessions() as session:
            run = await session.get(AutopilotRun, self.id)

            if run is None or run.status not in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
                return

            run.status = status.value
            run.error = error
            run.finished_at = datetime.now(timezone.utc)

            if status == AutopilotStatus.COMPLETED:
                run.stage = AutopilotStage.DONE.value

            await session.commit()

        await self.runtime.announce(self.id)


class AutopilotRuntime:
    """
    The autopilot runs going on this workstation.

    Attributes:
        sessions: Database session factory.
        bus: Event bus.
        runner: The scan runner, to tell a scan's research the goal.
        registry: Engine registry (unused directly, kept for the services
            autopilot constructs, which expect it).
        poll_interval: Seconds between checks of the scan it drives
            (replaced in tests).
    """

    def __init__(self, session_factory: Any, bus: EventBus, runner: Any, registry: Any):
        self.sessions = session_factory
        self.bus = bus
        self.runner = runner
        self.registry = registry
        self.runs: dict = {}
        self.poll_interval = POLL_INTERVAL

    async def announce(self, run_id: int) -> None:
        async with self.sessions() as session:
            run = await AutopilotRunRepository(session).with_target(run_id)

            if run is None:
                return

            await self.bus.publish(Event(EVENT, AutopilotRead.from_entity(run).model_dump(mode='json')))

    async def recover(self) -> None:
        async with self.sessions() as session:
            await AutopilotRunRepository(session).stop_running(RESTART_REASON)
            await session.commit()

    def launch(self, run_id: int) -> None:
        """
        Carry out a stored run. It works in a context of its own:
        whoever asked was checked when its scan was created.
        """

        run = Run(self, run_id)
        self.runs[run_id] = run
        run.task = asyncio.get_running_loop().create_task(run.main(), name=f'autopilot-{run_id}', context=contextvars.Context())
        run.task.add_done_callback(lambda _task: self.runs.pop(run_id, None))

    async def stop(self, run_id: int, reason: str = 'Stopped by the user') -> bool:
        """
        End a run and wait until its state is written.
        """

        run = self.runs.get(run_id)

        if run is None or run.task is None or run.task.done():
            return False

        run.reason = reason
        run.task.cancel()
        await asyncio.gather(run.task, return_exceptions=True)

        return True

    async def cancel_all(self) -> int:
        """
        End every run (the emergency stop; the scan it drives is halted
        on its own, this only makes sure the run notices at once).
        """

        return sum([await self.stop(run_id, 'halted') for run_id in list(self.runs)])

    async def close(self) -> None:
        for run_id in list(self.runs):
            await self.stop(run_id, 'shutdown')
