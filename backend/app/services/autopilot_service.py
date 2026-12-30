"""
Autopilot use cases (`docs/guides/autopilot.md`).

A run is validated and its scan queued here, the same checks a scan
started by hand goes through (`ScanService.create`); carrying it out —
watching the scan, sorting what it found and writing the report — is
`AutopilotRuntime`'s job, in the background.
"""

from datetime import datetime, timezone
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import current_principal
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, NotFoundError
from app.engines.registry import EngineRegistry
from app.models import AutopilotRun, AutopilotStage, AutopilotStatus, Scan
from app.models.session_profile import SessionProfile
from app.repositories import AutopilotRunRepository
from app.schemas.autopilot import AutopilotCreate, AutopilotRead
from app.schemas.scan import ScanCreate
from app.services.base import BaseService
from app.services.scan_defaults import defaults as scan_defaults
from app.services.scan_service import ScanService
from app.services.target_service import TargetService


if TYPE_CHECKING:
    from app.runtime.autopilot import AutopilotRuntime
    from app.runtime.scan_runner import ScanRunner


EVENT = 'autopilot.updated'

RESEARCH_REQUIRED_REASON = 'research_model_required'


class AutopilotService(BaseService):
    """
    Start, inspect, pause, resume and stop whole assessments.
    """

    def __init__(
        self,
        session:    AsyncSession,
        bus:        EventBus,
        runner:     'ScanRunner',
        registry:   EngineRegistry,
        autopilot:  'AutopilotRuntime',
    ):
        super().__init__(session, bus)

        self.runner = runner
        self.registry = registry
        self.autopilot = autopilot

    @property
    def runs(self) -> AutopilotRunRepository:
        """
        Autopilot run repository bound to this unit of work.
        """

        return AutopilotRunRepository(self.session)

    def scans(self) -> ScanService:
        """
        A ScanService over the same scan runner and engine registry.
        """

        return ScanService(self.session, self.bus, self.runner, self.registry)

    async def get(self, run_id: int) -> AutopilotRun:
        """
        Fetch a run with its target loaded.

        Raises:
            NotFoundError: If the run does not exist.
        """

        run = await self.runs.with_target(run_id)

        if run is None:
            raise NotFoundError('Autopilot run', run_id)

        return run

    async def list(self, target_id: Optional[int] = None) -> List[AutopilotRead]:
        """
        List runs, newest first.
        """

        return [AutopilotRead.from_entity(run) for run in await self.runs.list_all(target_id)]

    async def read(self, run_id: int) -> AutopilotRead:
        """
        One run as the API returns it.
        """

        return AutopilotRead.from_entity(await self.get(run_id))

    async def create(self, payload: AutopilotCreate) -> AutopilotRead:
        """
        Start a whole assessment: queue a scan of the target (crawler,
        signatures and, when a model is there for it, the research stage,
        unattended by default or waiting for approval if `payload.unattended`
        is off) through the same checks a scan started by hand goes
        through, then watch it to a report in the background.

        Raises:
            NotFoundError: The target does not exist.
            InvalidStateError: For wildcard targets.
            InvalidValueError: The saved account does not exist.
            ScopeViolationError: If the target's address is out of scope.
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The workspace's engagement rules refuse it.
        """

        target = await TargetService(self.session, self.bus).get(payload.target_id)

        config = await scan_defaults(self.session)
        engines = list(config.engines)

        if 'research' not in engines:
            engines = [*engines, 'research']

        config = config.model_copy(update={
            'engines':  engines,
            'research': config.research.model_copy(update={'unattended': payload.unattended}),
            'http':     config.http.model_copy(update={
                'session_profile_id': payload.session_profile_id,
                **({'headers': payload.headers} if payload.headers is not None else {}),
            }),
        })

        try:
            scan = await self.scans().create(ScanCreate(target_id=target.id, url=payload.url, config=config))

        except InvalidStateError as error:
            if (getattr(error, 'details', None) or {}).get('reason') != RESEARCH_REQUIRED_REASON:
                raise

            config = config.model_copy(update={'engines': [name for name in engines if name != 'research']})
            scan = await self.scans().create(ScanCreate(target_id=target.id, url=payload.url, config=config))

        principal = current_principal()
        agent = principal is not None and principal.is_agent
        now = datetime.now(timezone.utc)
        began = [f'Started a scan of {target.identifier} (#{scan.id})']

        if payload.session_profile_id is not None:
            account = await self.session.get(SessionProfile, payload.session_profile_id)
            began.append(f'The scan signs in as the saved account "{account.name}"')

        if config.http.headers:
            began.append(f'The scan sends extra headers: {", ".join(config.http.headers)}')

        if not payload.unattended and 'research' in config.engines:
            began.append("Waiting for your approval on each data-changing test request, in the scan's Research tab")

        run = await self.runs.create({
            'target_id':  target.id,
            'scan_id':    scan.id,
            'goal':       payload.goal,
            'status':     AutopilotStatus.RUNNING.value,
            'stage':      AutopilotStage.SCAN.value,
            'actor':      'agent' if agent else 'user',
            'agent_id':   principal.agent_id if agent else None,
            'unattended': payload.unattended,
            'timeline':   [{'ts': now.isoformat(), 'stage': AutopilotStage.SCAN.value, 'message': message} for message in began],
            'summary':    {},
            'started_at': now,
        })

        await self.commit()

        result = AutopilotRead.from_entity(await self.get(run.id))
        await self.announce(EVENT, result.model_dump(mode='json'))
        self.autopilot.launch(run.id)

        return result

    async def pause(self, run_id: int) -> AutopilotRead:
        """
        Pause the scan a run drives, before its next request.

        Raises:
            InvalidStateError: The run is not scanning here.
        """

        run = await self.get(run_id)

        if run.status != AutopilotStatus.RUNNING.value or run.stage != AutopilotStage.SCAN.value or run.scan_id is None:
            raise InvalidStateError(f'Autopilot run {run_id} can only be paused while its scan runs; only a run driving a scan here can')

        await self.scans().pause(run.scan_id)
        run.status = AutopilotStatus.PAUSED.value
        await self.commit()

        result = AutopilotRead.from_entity(await self.get(run_id))
        await self.announce(EVENT, result.model_dump(mode='json'))

        return result

    async def resume(self, run_id: int) -> AutopilotRead:
        """
        Resume a paused run.

        Raises:
            InvalidStateError: The run is not paused.
        """

        run = await self.get(run_id)

        if run.status != AutopilotStatus.PAUSED.value or run.scan_id is None:
            raise InvalidStateError(f'Autopilot run {run_id} is not paused')

        await self.scans().resume(run.scan_id)
        run.status = AutopilotStatus.RUNNING.value
        await self.commit()

        result = AutopilotRead.from_entity(await self.get(run_id))
        await self.announce(EVENT, result.model_dump(mode='json'))

        return result

    async def redirect(self, run_id: int, goal: Optional[str]) -> AutopilotRead:
        """
        Change what a run in progress is asked to focus on. The run's
        own loop tells its research the new goal the same best-effort
        way it told the one it started with — on its next tick, once
        the research stage is reachable — and the report it writes at
        the end uses this value, not the one it started with.

        Raises:
            InvalidStateError: The run already finished.
        """

        run = await self.get(run_id)

        if run.status not in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
            raise InvalidStateError(f'Autopilot run {run_id} already {run.status}')

        run.goal = goal
        run.goal_applied = False
        await self.commit()

        result = AutopilotRead.from_entity(await self.get(run_id))
        await self.announce(EVENT, result.model_dump(mode='json'))

        return result

    async def stop(self, run_id: int) -> AutopilotRead:
        """
        End a run: cancel the scan it drives if still active, and stop
        the run itself. What it already proved stays as findings; it
        writes no report.

        Raises:
            InvalidStateError: The run already finished.
        """

        run = await self.get(run_id)

        if run.status not in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
            raise InvalidStateError(f'Autopilot run {run_id} already {run.status}')

        if run.scan_id is not None:
            scan = await self.session.get(Scan, run.scan_id)

            if scan is not None and scan.is_active:
                try:
                    await self.scans().cancel(run.scan_id)

                except InvalidStateError:
                    pass

        await self.commit()

        handled = await self.autopilot.stop(run_id)

        if handled:
            # The run's own task just committed the stop through a session
            # of its own; this session's identity map still holds the run
            # as it was before, since expire_on_commit is off. Drop it so
            # the read below sees what the task wrote, not what we loaded.
            self.session.expire_all()

        else:
            run = await self.get(run_id)

            if run.status in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
                run.status = AutopilotStatus.STOPPED.value
                run.error = 'Stopped by the user'
                run.finished_at = datetime.now(timezone.utc)
                await self.commit()

        result = AutopilotRead.from_entity(await self.get(run_id))
        await self.announce(EVENT, result.model_dump(mode='json'))

        return result

    async def delete(self, run_id: int) -> None:
        """
        Delete a finished run; the scan and report it made are kept.

        Raises:
            InvalidStateError: The run is still active.
        """

        run = await self.get(run_id)

        if run.status in (AutopilotStatus.RUNNING.value, AutopilotStatus.PAUSED.value):
            raise InvalidStateError('Stop the run before deleting it')

        await self.runs.delete(run)
        await self.commit()

        await self.announce('autopilot.deleted', {'id': run_id})
