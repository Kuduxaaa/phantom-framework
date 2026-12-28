"""
Autopilot endpoints (`docs/guides/autopilot.md`): one whole assessment of
a target, from a goal to a report.
"""

from typing import List, Optional

from fastapi import APIRouter, status

from app.api.deps import Autopilot
from app.schemas.autopilot import AutopilotCreate, AutopilotRead, AutopilotRedirect


router = APIRouter(prefix='/autopilot-runs', tags=['autopilot'])


@router.get('', response_model=List[AutopilotRead])
async def list_runs(autopilot: Autopilot, target_id: Optional[int] = None) -> List[AutopilotRead]:
    """
    List autopilot runs, newest first.
    """

    return await autopilot.list(target_id)


@router.post('', response_model=AutopilotRead, status_code=status.HTTP_202_ACCEPTED)
async def create_run(payload: AutopilotCreate, autopilot: Autopilot) -> AutopilotRead:
    """
    Start a whole assessment of a target: a scan starts at once, inside
    the current scope and engagement rules, and once it finishes this
    run gathers what it proved into a report. Progress is streamed over
    the realtime channel as `autopilot.updated`.
    """

    return await autopilot.create(payload)


@router.get('/{run_id}', response_model=AutopilotRead)
async def get_run(run_id: int, autopilot: Autopilot) -> AutopilotRead:
    """
    One run: its stage, timeline, and the scan and report it made.
    """

    return await autopilot.read(run_id)


@router.post('/{run_id}/goal', response_model=AutopilotRead)
async def redirect_run(run_id: int, payload: AutopilotRedirect, autopilot: Autopilot) -> AutopilotRead:
    """
    Change what a run in progress is asked to focus on; told to the
    research again as soon as it is reachable.
    """

    return await autopilot.redirect(run_id, payload.goal)


@router.post('/{run_id}/pause', response_model=AutopilotRead)
async def pause_run(run_id: int, autopilot: Autopilot) -> AutopilotRead:
    """
    Pause the scan a run drives, before its next request.
    """

    return await autopilot.pause(run_id)


@router.post('/{run_id}/resume', response_model=AutopilotRead)
async def resume_run(run_id: int, autopilot: Autopilot) -> AutopilotRead:
    """
    Resume a paused run.
    """

    return await autopilot.resume(run_id)


@router.post('/{run_id}/stop', response_model=AutopilotRead)
async def stop_run(run_id: int, autopilot: Autopilot) -> AutopilotRead:
    """
    End a run now; it writes no report. What it already proved stays as
    findings.
    """

    return await autopilot.stop(run_id)


@router.delete('/{run_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_run(run_id: int, autopilot: Autopilot) -> None:
    """
    Delete a finished run; the scan and report it made are kept.
    """

    await autopilot.delete(run_id)
