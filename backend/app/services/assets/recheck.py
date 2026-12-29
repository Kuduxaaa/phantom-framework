"""
Scheduled active re-check of a workspace's assets (`docs/guides/assets.md`,
"Re-check on a schedule").

A workspace can ask for its in-scope hosts to be checked again every few
hours with the active discovery steps it chooses: Scan ports, Collect
certificates, Probe web services and Find WebSockets. Each run goes
through exactly the same code as the buttons in Assets › Discover, so
the scope, the excluded networks, the engagement rules and the
emergency stop are checked at that moment, host by host; nothing
authorised when the plan was saved carries over. A step that is
refused or fails is recorded with the reason and the next step still
runs. Assets new to the inventory after a run raise one notification.
The plan and the last run are kept as an app setting; turning
the re-check on, changing it and running it now are the user's.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

from sqlalchemy import func, select

from app.core.agents.context import in_agent_call
from app.core.background import every
from app.core.exceptions import PermissionDeniedError, PhantomError
from app.models.research_asset import ResearchAsset
from app.repositories import AppSettingRepository
from app.schemas.assets.recheck import RecheckOutcome, RecheckPlan, RecheckRead, RecheckRun
from app.services.assets.certificates import collect as collect_certificates
from app.services.assets.facade import AssetServices
from app.services.assets.ports import scan_workspace
from app.services.assets.probe import probe_hosts
from app.services.assets.websockets import find_websockets
from app.services.notifications import notify
from app.services.proxy_service import ProxyService
from app.utils.logger import logger


KEY = 'assets.recheck'

TICK_SECONDS = 300


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse(value: Optional[Dict[str, Any]]) -> RecheckRead:
    """
    The stored plan and last run, or an empty plan when nothing (valid)
    is stored.
    """

    try:
        return RecheckRead.model_validate(value or {})

    except ValueError:
        logger.warning('A stored asset re-check plan is not valid any more; it is off')

        return RecheckRead()


def next_run(plan: RecheckRead, after: Optional[datetime]) -> Optional[datetime]:
    """
    When the plan runs next: off when every_hours is 0, now when it never
    ran.
    """

    if plan.every_hours <= 0:
        return None

    if after is None:
        return utc_now()

    if after.tzinfo is None:
        after = after.replace(tzinfo=timezone.utc)

    return after + timedelta(hours=plan.every_hours)


async def read_plan(session: Any) -> RecheckRead:
    """
    A workspace's re-check plan, when it runs next and its last run.
    """

    setting = await AppSettingRepository(session).get_by_key(KEY)
    plan = parse(setting.value if setting is not None else None)
    plan.next_run_at = next_run(plan, plan.last_run.started_at if plan.last_run else None)

    return plan


async def save(session: Any, plan: RecheckRead) -> None:
    value = plan.model_dump(mode='json', exclude={'next_run_at'})
    await AppSettingRepository(session).put(KEY, value)
    await session.commit()


async def set_plan(session: Any, payload: RecheckPlan) -> RecheckRead:
    """
    Save a workspace's plan, keeping its last run.

    Raises:
        PermissionDeniedError: An agent asked.
    """

    if in_agent_call():
        raise PermissionDeniedError('Scheduling active discovery is a decision for the user', details={'action': 'asset_recheck'})

    current = await read_plan(session)
    plan = RecheckRead(every_hours=payload.every_hours, steps=list(dict.fromkeys(payload.steps)), last_run=current.last_run)
    await save(session, plan)

    return await read_plan(session)


async def count_assets(session: Any) -> int:
    return int((await session.execute(select(func.count(ResearchAsset.id)))).scalar_one())


async def run_step(step: str, facade: AssetServices, workspace: Any, container: Any) -> RecheckOutcome:
    """
    One discovery step, the same call the Discover menu makes.
    """

    container.safety.check('scan')

    if step == 'ports':
        result, _imported = await scan_workspace(facade, workspace, container.engagement, None)

        return RecheckOutcome(step='ports', done=len(result.scanned), skipped=[f'{host}: {reason}' for host, reason in result.skipped])

    if step == 'certificates':
        result = await collect_certificates(facade, workspace, container.engagement, None)

        return RecheckOutcome(step='certificates', done=len(result['certificates']), skipped=[f'{item["host"]}: {item["reason"]}' for item in result['skipped']])

    if step == 'websockets':
        result = await find_websockets(facade, workspace, container.engagement, None)

        return RecheckOutcome(step='websockets', done=len(result['found']), skipped=[f'{item["host"]}: {item["reason"]}' for item in result['skipped']])

    proxy = ProxyService(facade.session, facade.bus, container.safety, container.engagement)
    probe, _synced = await probe_hosts(proxy, facade, None)

    return RecheckOutcome(step='probe', done=len(probe.answered), skipped=[f'{host}: {reason}' for host, reason in probe.failed])


async def run_recheck(session: Any, container: Any, trigger: str) -> RecheckRead:
    """
    Run a workspace's plan once and record the run.

    Raises:
        PermissionDeniedError: An agent asked for a manual run.
        NotFoundError: The workspace does not exist.
    """

    if trigger == 'manual' and in_agent_call():
        raise PermissionDeniedError('Running active discovery is a decision for the user', details={'action': 'asset_recheck'})

    facade = AssetServices(session, container.bus)
    workspace = await facade.inventory.workspace()
    plan = await read_plan(session)
    run = RecheckRun(started_at=utc_now(), trigger=trigger)
    before = await count_assets(session)

    for step in plan.steps:
        try:
            run.outcomes.append(await run_step(step, facade, workspace, container))

        except PhantomError as error:
            await session.rollback()
            await session.refresh(workspace)
            run.outcomes.append(RecheckOutcome(step=step, error=str(error)))

        except Exception as error:
            logger.exception('Asset re-check step %s failed', step)
            await session.rollback()
            await session.refresh(workspace)
            run.outcomes.append(RecheckOutcome(step=step, error=f'{type(error).__name__}: the step failed'))

    run.created = max(0, await count_assets(session) - before)
    plan.last_run = run
    await save(session, plan)

    if run.created:
        await notify(session, container.bus, 'new_assets', f'{run.created} new asset{"s" if run.created != 1 else ""} found by the re-check', 'Found by the scheduled active re-check; review them in Assets.', '/assets?review=discovered', 'assets')
        await session.commit()

    return await read_plan(session)


async def recheck_due(container: Any, clock: Callable[[], datetime] = utc_now) -> int:
    """
    Run the plan when it is on and due; how many ran.
    """

    async with container.session_factory() as session:
        plan = await read_plan(session)

    if plan.every_hours <= 0 or (plan.next_run_at is not None and plan.last_run is not None and plan.next_run_at > clock()):
        return 0

    try:
        async with container.session_factory() as session:
            await run_recheck(session, container, 'schedule')

    except Exception:
        logger.exception('The scheduled asset re-check failed')

        return 0

    return 1


async def follow_asset_recheck(container: Any) -> None:
    """
    Look for due plans every few minutes.
    """

    await every(TICK_SECONDS, lambda: recheck_due(container), 'The asset re-check plan could not be read')
