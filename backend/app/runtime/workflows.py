"""
Schedule and event triggers of workflows (`docs/guides/workflows.md`).

A schedule starts a run once per slot of its interval; an event starts
one per scan that completes or finding that is created in the
workflow's workspace. Each start carries a key for its slot or event, so a
repeat delivery, a restart or two triggers firing together never start
the same run twice.
"""

import asyncio

from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

from sqlalchemy import select

from app.core.exceptions import PhantomError
from app.core.events import Event
from app.models.research_workflow import ResearchWorkflow
from app.services.workflows.engine import engine
from app.utils.logger import logger


TICK_SECONDS = 30.0


def event_of(event: Event) -> Optional[Tuple[str, str]]:
    """
    The workflow event a bus event stands for, with its dedupe key.
    """

    data = event.data or {}

    if event.type == 'scan.updated' and str(data.get('status', '')).lower() == 'completed' and data.get('id') is not None:
        return 'scan.completed', f'scan:{data["id"]}'

    if event.type == 'finding.created' and data.get('id') is not None:
        return 'finding.created', f'finding:{data["id"]}'

    return None


async def enabled(container: Any) -> List[ResearchWorkflow]:
    async with container.session_factory() as session:
        query = select(ResearchWorkflow).where(ResearchWorkflow.enabled.is_(True))

        return list((await session.execute(query)).scalars())


async def start(container: Any, workflow_id: int, trigger: str, key: str) -> None:
    try:
        await engine(container).start(workflow_id, trigger, key)

    except PhantomError as error:
        logger.info('Workflow %d was not started by %s: %s', workflow_id, trigger, error)


async def tick(container: Any, moment: Optional[datetime] = None) -> None:
    """
    Start the runs whose schedule slot has come.
    """

    moment = moment or datetime.now(timezone.utc)

    for workflow in await enabled(container):
        for trigger in workflow.triggers or []:
            if trigger.get('kind') == 'schedule' and trigger.get('every_minutes'):
                slot = int(moment.timestamp() // (int(trigger['every_minutes']) * 60))
                await start(container, workflow.id, 'schedule', f'schedule:{trigger["every_minutes"]}:{slot}')


async def on_event(container: Any, event: Event) -> None:
    found = event_of(event)

    if found is None:
        return

    name, key = found

    for workflow in await enabled(container):
        if any(trigger.get('kind') == 'event' and trigger.get('event') == name for trigger in workflow.triggers or []):
            await start(container, workflow.id, 'event', key)


async def follow_workflows(container: Any) -> None:
    """
    Watch schedules and events until cancelled.
    """

    async def schedules() -> None:
        while True:
            try:
                await tick(container)

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.warning('Workflow schedules could not be checked', exc_info=True)

            await asyncio.sleep(TICK_SECONDS)

    clock = asyncio.get_running_loop().create_task(schedules())
    subscription = container.bus.subscribe()

    try:
        async for event in subscription:
            try:
                await on_event(container, event)

            except asyncio.CancelledError:
                raise

            except Exception:
                logger.warning('A workflow event could not be handled', exc_info=True)

    finally:
        clock.cancel()
        subscription.close()

        try:
            await asyncio.wait_for(engine(container).stop(), 7.0)

        except (asyncio.TimeoutError, asyncio.CancelledError):
            logger.warning('Workflow runs did not stop in time')
