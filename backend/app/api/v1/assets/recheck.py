"""
Scheduled active re-check endpoints (`docs/guides/assets.md`, "Re-check
on a schedule"). Reading the plan is open to agents; saving it and
running it now are the user's.
"""

from fastapi import APIRouter

from app.api.deps import Assets, ContainerDep
from app.api.v1.connections.guard import UserOnly
from app.runtime.safety import refuse_if_halted
from app.schemas.assets.recheck import RecheckPlan, RecheckRead
from app.services.assets.recheck import read_plan, run_recheck, set_plan


router = APIRouter(prefix='/assets', tags=['assets'])


@router.get('/recheck', response_model=RecheckRead)
async def get_recheck(assets: Assets) -> RecheckRead:
    """
    The workspace's re-check plan, when it runs next and its last run.
    """

    await assets.inventory.workspace()

    return await read_plan(assets.session)


@router.put('/recheck', response_model=RecheckRead, dependencies=UserOnly)
async def put_recheck(payload: RecheckPlan, assets: Assets) -> RecheckRead:
    """
    Turn the re-check on or off, or change how often and with what.
    """

    await assets.inventory.workspace()

    return await set_plan(assets.session, payload)


@router.post('/recheck/run', response_model=RecheckRead, dependencies=UserOnly)
async def run_recheck_now(assets: Assets, container: ContainerDep) -> RecheckRead:
    """
    Run the plan's steps once now, under the scope and engagement rules.
    """

    refuse_if_halted(container.safety, 'scan')

    return await run_recheck(assets.session, container, 'manual')
