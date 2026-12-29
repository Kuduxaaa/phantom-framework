"""
Scheduled scans (`docs/guides/scans.md`, "Schedules").

Creating, changing and deleting a schedule is the user's decision:
repeated active testing is never set up by an agent. A due run goes
through `ScanService.create` exactly like a new scan, so scope, the
engagement rules and the emergency stop are evaluated when it runs. A
run that is refused is recorded with the reason and tried again at the
next interval; a run is skipped while the schedule's previous scan is
still queued or running.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from pydantic import ValidationError
from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.background import every
from app.core.exceptions import NotFoundError, PermissionDeniedError, PhantomError
from app.models import Scan, ScanStatus
from app.models.scan_schedule import ScanSchedule
from app.schemas.scan import ScanConfig, ScanCreate, ScheduleCreate, ScheduleRead, ScheduleUpdate
from app.services.scan_service import ScanService
from app.services.target_service import TargetService
from app.services.workspace_service import WorkspaceService
from app.utils.logger import logger


EVENT = 'scan_schedule.updated'

TICK_SECONDS = 60

LIVE = (ScanStatus.QUEUED, ScanStatus.RUNNING)


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is None or moment.tzinfo is not None:
        return moment

    return moment.replace(tzinfo=timezone.utc)


def user_only(action: str) -> None:
    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})


class ScanScheduleService(ScanService):
    """
    Schedules of a workspace, and running the due ones.
    """

    async def owned(self, schedule_id: int) -> ScanSchedule:
        row = await self.session.get(ScanSchedule, schedule_id)

        if row is None:
            raise NotFoundError('Scan schedule', schedule_id)

        return row

    async def list_schedules(self) -> List[ScheduleRead]:
        rows = (await self.session.execute(select(ScanSchedule).order_by(ScanSchedule.id))).scalars().all()

        return [ScheduleRead.model_validate(row) for row in rows]

    async def create_schedule(self, payload: ScheduleCreate) -> ScheduleRead:
        """
        Add a schedule; its first run is due after `first_in_minutes`
        (default: one interval from now).

        Raises:
            ScopeViolationError: The address is out of scope now.
        """

        user_only('Scheduling scans')

        target = await TargetService(self.session, self.bus).get(payload.target_id)
        self.registry.validate(payload.config.engines)
        self.admit(payload.url or f'https://{target.identifier}', await WorkspaceService(self.session, self.bus).get())

        first = now() + (timedelta(minutes=payload.first_in_minutes) if payload.first_in_minutes is not None else timedelta(hours=payload.every_hours))
        row = ScanSchedule(
            target_id   = target.id,
            name        = payload.name or f'Every {payload.every_hours} h on {target.identifier}',
            url         = payload.url,
            config      = payload.config.model_dump(mode='json'),
            every_hours = payload.every_hours,
            next_run_at = first,
        )
        self.session.add(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'created', 'id': row.id})

        return ScheduleRead.model_validate(row)

    async def update_schedule(self, schedule_id: int, payload: ScheduleUpdate) -> ScheduleRead:
        user_only('Changing a scan schedule')

        row = await self.owned(schedule_id)

        if payload.name is not None:
            row.name = payload.name

        if payload.every_hours is not None:
            row.every_hours = payload.every_hours
            row.next_run_at = (aware(row.last_run_at) or now()) + timedelta(hours=payload.every_hours)

        if payload.enabled is not None:
            row.enabled = payload.enabled

            if payload.enabled and aware(row.next_run_at) < now():
                row.next_run_at = now() + timedelta(minutes=1)

        await self.commit()
        await self.announce(EVENT, {'action': 'updated', 'id': row.id})

        return ScheduleRead.model_validate(row)

    async def delete_schedule(self, schedule_id: int) -> None:
        user_only('Deleting a scan schedule')

        row = await self.owned(schedule_id)
        await self.session.delete(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'deleted', 'id': schedule_id})

    async def run(self, row: ScanSchedule) -> None:
        """
        Run one schedule now: create its scan through the normal checks,
        or record why it could not run.
        """

        moment = now()

        if row.last_scan_id is not None:
            previous = await self.session.get(Scan, row.last_scan_id)

            if previous is not None and previous.status in LIVE:
                row.last_outcome, row.last_message = 'skipped', f'Scan #{previous.id} of this schedule is still {previous.status.value}'
                row.next_run_at = moment + timedelta(hours=row.every_hours)
                await self.commit()
                return

        try:
            scan = await self.create(ScanCreate(target_id=row.target_id, url=row.url, config=ScanConfig.model_validate(row.config or {})))
            row.last_scan_id, row.last_outcome, row.last_message = scan.id, 'started', None
        except ValidationError as error:
            fields = ', '.join('.'.join(str(part) for part in item['loc']) for item in error.errors())
            row.last_outcome, row.last_message = 'refused', f'The saved scan settings are no longer valid ({fields}); create the schedule again'[:300]
            logger.warning('Scheduled scan %s has settings that are no longer valid: %s', row.id, fields)
        except PhantomError as error:
            row.last_outcome, row.last_message = 'refused', str(error)[:300]
            logger.info('Scheduled scan %s refused: %s', row.id, error)

        row.last_run_at = moment
        row.next_run_at = moment + timedelta(hours=row.every_hours)
        await self.commit()
        await self.announce(EVENT, {'action': 'ran', 'id': row.id, 'outcome': row.last_outcome})

    async def postpone(self, schedule_id: int) -> None:
        """
        Record that a run failed unexpectedly and wait for the next
        interval, so a schedule that always fails does not run every
        minute.
        """

        await self.session.rollback()
        row = await self.session.get(ScanSchedule, schedule_id)

        if row is None:
            return

        row.last_run_at = now()
        row.next_run_at = row.last_run_at + timedelta(hours=row.every_hours)
        row.last_outcome, row.last_message = 'refused', 'The scan could not be started because of an internal error; the log has the details'
        await self.commit()
        await self.announce(EVENT, {'action': 'ran', 'id': row.id, 'outcome': row.last_outcome})

    async def run_now(self, schedule_id: int) -> ScheduleRead:
        user_only('Running a scan schedule')

        row = await self.owned(schedule_id)
        await self.run(row)

        return ScheduleRead.model_validate(row)


async def run_due(session_factory: Any, bus: Any, runner: Any, registry: Any, moment: Optional[datetime] = None) -> int:
    """
    Run every enabled schedule that is due; how many ran. One that fails
    does not keep the others from running.
    """

    cutoff = moment or now()

    async with session_factory() as session:
        due = (await session.execute(select(ScanSchedule.id).where(ScanSchedule.enabled.is_(True), ScanSchedule.next_run_at <= cutoff).order_by(ScanSchedule.next_run_at))).scalars().all()

    for schedule_id in due:
        async with session_factory() as session:
            service = ScanScheduleService(session, bus, runner, registry)
            row = await session.get(ScanSchedule, schedule_id)

            if row is None:
                continue

            try:
                await service.run(row)

            except Exception:
                logger.exception('Scheduled scan %s failed to start', schedule_id)
                await service.postpone(schedule_id)

    return len(due)


async def follow_scan_schedules(session_factory: Any, bus: Any, runner: Any, registry: Any) -> None:
    """
    Run due schedules every minute.
    """

    await every(TICK_SECONDS, lambda: run_due(session_factory, bus, runner, registry), 'Scheduled scans failed')
